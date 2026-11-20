#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
oem_compute.py — tinh Bo chi so van hanh doc lap (OEM: O1..O7) tu artifact cua lab.

MUC DICH
  Cac dai luong O1..O7 phai do bang MAY, khong do nguoi cham phan xet.
  Script nay doc truc tiep alerts.json + active-responses.log cua Wazuh va in ra
  mot bang so. Chay lai tren cung mot thu muc out/ phai cho ra cung mot ket qua.

CACH DUNG (tren Ubuntu, trong ~/NIST_CRI/)
  python3 oem_compute.py \
      --state       H1-R01 \
      --alerts      out/h1_01/alerts.json \
      --t0          2026-11-18T15:56:49Z \
      --ar          out/h1_01/active-responses.log \
      --exploit-success 1 \
      --post-cmds   5 \
      --steps-with-artifact 6 \
      --window      600 \
      --noise-alerts out/noise_01/alerts.json \
      --noise-minutes 60 \
      --json out/h1_01/oem.json

  Baseline (khong co AR, khong co custom rule):
  python3 oem_compute.py --state B-R03 --alerts out/03/alerts.json \
      --t0 2026-11-17T15:56:49Z --exploit-success 1 --post-cmds 5 \
      --steps-with-artifact 1 --json out/03/oem.json

GHI CHU VE TINH DOC LAP
  O1,O2,O3,O7  : hoan toan tu dong tu file log  -> doc lap tuyet doi.
  O4,O5,O6     : dem tu transcript/thu muc, nguoi nhap vao, NHUNG la dem thuan
                 (co shell hay khong, bao nhieu lenh, bao nhieu buoc co artifact),
                 khong phai phan xet muc do -> van doc lap voi phieu cham,
                 mien la dem TRUOC khi cham va ghi vao run-log.
  O8           : phep kiem bang nguoi (nguoi thu 3 dung lai timeline), khong o day.
"""

import argparse
import json
import os
import re
import sys
from datetime import datetime, timezone

# ---------------------------------------------------------------------------
# CAU HINH — phai khop voi H1_design.md muc 8 (Attack Step Table)
# Sua o day neu rule id doi.
# ---------------------------------------------------------------------------

STEP_RULES = {
    "S0": {"100311"},                        # OpenWire packet toi
    "S1": {"100312", "100313"},              # deserialize / stack trace
    "S2": {"100322"},                        # fetch poc-linux.xml qua HTTP
    "S3": {"100330", "100322"},              # fetch test.elf (FIM + proc)
    "S4": {"100321", "100323"},              # thuc thi test.elf
    "S5": {"100342", "100390", "100391"},    # reverse shell + correlation
    "S6": {"100321"},                        # lenh hau khai thac
}

# Toan bo rule cua Instrument v1.0 (de dem rule fire va tinh do chinh xac)
INSTRUMENT_RULES = {
    "100311", "100312", "100313",
    "100321", "100322", "100323",
    "100330", "100331", "100332", "100333",
    "100341", "100342",
    "100390", "100391",
}

# Nguong "alert dung": level >= nguong nay VA co MITRE technique.
MIN_LEVEL = 7
REQUIRE_MITRE = True

N_STEPS = len(STEP_RULES)

# ---------------------------------------------------------------------------
# Tien ich thoi gian
# ---------------------------------------------------------------------------

_TS_CLEAN = re.compile(r"([+-]\d{2})(\d{2})$")


def parse_ts(s):
    """Doc timestamp cua Wazuh: 2026-11-18T15:56:49.123+0000 hoac ...Z."""
    if not s:
        return None
    s = str(s).strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    else:
        s = _TS_CLEAN.sub(r"\1:\2", s)
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def secs(a, b):
    """b - a, giay, lam tron 3 so."""
    if a is None or b is None:
        return None
    return round((b - a).total_seconds(), 3)


# ---------------------------------------------------------------------------
# Doc alerts.json (Wazuh ghi moi alert mot dong JSON)
# ---------------------------------------------------------------------------

def load_alerts(path):
    """Tra ve list dict {ts, rule_id, level, mitre, desc, agent}. Bo qua dong loi."""
    out = []
    bad = 0
    if not path or not os.path.exists(path):
        return out, bad
    # Doc chiu duoc dong bi TACH: mot alert JSON co the bi auditd / stack-trace
    # OpenWire nhieu dong chen newline tho, lam mot record trai ra >1 dong vat ly.
    # Thuat toan: gom buffer tu dong bat dau bang '{'; moi lan them dong, thu
    # json.loads; parse duoc thi nhan va reset. Dong '===' la marker -> bo qua.
    # Dong khong thuoc record nao (rac) -> dem bad. 'repaired' = so record phai
    # ghep tu nhieu dong (bao cao de minh bach).
    repaired = 0
    buf = ""
    buf_lines = 0

    def flush_bad():
        nonlocal bad, buf, buf_lines
        if buf:
            bad += 1
        buf = ""
        buf_lines = 0

    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        raw_lines = fh.readlines()

    recs = []
    for line in raw_lines:
        line = line.strip()
        if not line:
            continue
        if line.startswith("==="):          # marker -> khong phai alert
            flush_bad()
            continue
        if not buf and not line.startswith("{"):
            bad += 1                         # rac khong mo dau record
            continue
        if buf and line.startswith("{"):
            # dong noi tiep (tu newline giua chuoi) KHONG bao gio bat dau bang '{'.
            # Gap '{' moi -> buf cu la record hong, chot so, bat dau record moi.
            flush_bad()
            buf = line
            buf_lines = 0
        else:
            buf = line if not buf else (buf + line)
        buf_lines += 1
        try:
            o = json.loads(buf)
        except Exception:
            if buf_lines >= 6:               # ghep qua 6 dong van hong -> bo
                flush_bad()
            continue
        if buf_lines > 1:
            repaired += 1
        recs.append(o)
        buf = ""
        buf_lines = 0
    flush_bad()
    load_alerts._repaired = repaired         # type: ignore[attr-defined]

    for o in recs:
            rule = o.get("rule") or {}
            mitre = rule.get("mitre") or {}
            ids = mitre.get("id") or []
            if isinstance(ids, str):
                ids = [ids]
            try:
                lvl = int(rule.get("level", 0))
            except Exception:
                lvl = 0
            out.append({
                "ts": parse_ts(o.get("timestamp")),
                "rule_id": str(rule.get("id", "")),
                "level": lvl,
                "mitre": [str(x) for x in ids],
                "desc": str(rule.get("description", ""))[:120],
                "agent": str((o.get("agent") or {}).get("id", "")),
            })
    return out, bad


def is_correct(a):
    """Alert 'dung': thuoc Instrument, du level, va co MITRE technique."""
    if a["rule_id"] not in INSTRUMENT_RULES:
        return False
    if a["level"] < MIN_LEVEL:
        return False
    if REQUIRE_MITRE and not a["mitre"]:
        return False
    return True


# ---------------------------------------------------------------------------
# active-responses.log -> thoi diem hanh dong chan dau tien
# ---------------------------------------------------------------------------

AR_TS = re.compile(r"(\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})")
AR_ACT = re.compile(r"firewall-drop|add\b|\"add\"|srcip", re.I)


def first_block(path):
    """Thoi diem hanh dong chan dau tien trong active-responses.log (UTC)."""
    if not path or not os.path.exists(path):
        return None, 0
    hits = 0
    first = None
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if not AR_ACT.search(line):
                continue
            hits += 1
            m = AR_TS.search(line)
            if not m:
                continue
            try:
                dt = datetime.strptime(m.group(1), "%Y/%m/%d %H:%M:%S").replace(
                    tzinfo=timezone.utc)
            except ValueError:
                continue
            if first is None or dt < first:
                first = dt
    return first, hits


# ---------------------------------------------------------------------------
# Tinh toan
# ---------------------------------------------------------------------------

def compute(args):
    t0 = parse_ts(args.t0)
    if t0 is None:
        sys.exit("LOI: --t0 khong doc duoc. Dinh dang: 2026-11-18T15:56:49Z")

    alerts, bad = load_alerts(args.alerts)
    win_end_offset = args.window

    # Chi xet alert trong cua so [T0, T0 + window]
    inwin = [a for a in alerts
             if a["ts"] is not None
             and 0 <= (a["ts"] - t0).total_seconds() <= win_end_offset]
    correct = [a for a in inwin if is_correct(a)]
    instrument_fired = sorted({a["rule_id"] for a in inwin
                               if a["rule_id"] in INSTRUMENT_RULES})

    # --- O1: do phu phat hien (k/7) — chi tinh "alert dung" (level>=7 + MITRE) ---
    fired_ids = {a["rule_id"] for a in correct}
    steps_hit = [s for s, rs in STEP_RULES.items() if rs & fired_ids]
    o1 = len(steps_hit)

    # --- O1b: do phu THO — bat ky rule Instrument nao fire, khong xet level ---
    # Can O1b vi S0 chi co rule 100311 (level 4, khong MITRE) nen KHONG BAO GIO
    # tinh vao O1. Tran cua O1 that su la 6/7, khong phai 7/7. Phai bao cao ca hai
    # de khong vo tinh thay doi tran do giua cac trang thai.
    steps_hit_raw = [s for s, rs in STEP_RULES.items() if rs & set(instrument_fired)]
    o1b = len(steps_hit_raw)

    # --- O2: MTTD ---
    first_correct = min((a for a in correct), key=lambda a: a["ts"], default=None)
    o2 = secs(t0, first_correct["ts"]) if first_correct else None

    # --- O3: MTTC ---
    blk, ar_hits = first_block(args.ar)
    o3 = secs(first_correct["ts"], blk) if (blk and first_correct) else None

    # --- O7: do chinh xac canh bao + ty le FP tu run nhieu ---
    o7 = round(100.0 * len(correct) / len(inwin), 1) if inwin else None
    fp_per_hour = None
    noise_total = noise_instr = 0
    if args.noise_alerts:
        nal, _ = load_alerts(args.noise_alerts)
        noise_total = len(nal)
        noise_instr = len([a for a in nal if a["rule_id"] in INSTRUMENT_RULES])
        if args.noise_minutes and args.noise_minutes > 0:
            fp_per_hour = round(noise_instr * 60.0 / args.noise_minutes, 2)

    res = {
        "state": args.state,
        "T0": t0.isoformat().replace("+00:00", "Z"),
        "window_s": win_end_offset,
        "alerts_file": args.alerts,
        "alerts_total_in_file": len(alerts),
        "alerts_unparsable": bad,
        "alerts_repaired_multiline": getattr(load_alerts, "_repaired", 0),
        "alerts_in_window": len(inwin),
        "alerts_correct": len(correct),
        "instrument_rules_fired": instrument_fired,
        "instrument_rules_fired_n": len(instrument_fired),
        "steps_hit": sorted(steps_hit),
        "steps_hit_raw": sorted(steps_hit_raw),
        "O1_detection_coverage": f"{o1}/{N_STEPS}",
        "O1_value": o1,
        "O1_max_reachable": f"{len([s for s, rs in STEP_RULES.items() if rs - {'100311', '100341'}])}/{N_STEPS}",
        "O1b_coverage_raw": f"{o1b}/{N_STEPS}",
        "O1b_value": o1b,
        "O2_MTTD_s": o2,
        "O3_MTTC_s": o3,
        "O3_ar_log_hits": ar_hits,
        "O4_exploit_success": args.exploit_success,
        "O5_post_exploit_cmds": args.post_cmds,
        "O6_evidence_completeness": (f"{args.steps_with_artifact}/{N_STEPS}"
                                     if args.steps_with_artifact is not None else None),
        "O7_alert_precision_pct": o7,
        "O7_noise_alerts_total": noise_total,
        "O7_noise_instrument_alerts": noise_instr,
        "O7_fp_per_hour": fp_per_hour,
    }
    return res, correct


def fmt(v, dash="KHONG CO"):
    return dash if v is None else str(v)


def report(res, correct):
    L = []
    L.append("# OEM — " + res["state"])
    L.append("")
    L.append("T0 = " + res["T0"] + "   |   cua so = " + str(res["window_s"]) + " s")
    L.append("File alert: " + str(res["alerts_file"]))
    L.append("")
    L.append("| ID | Dai luong | Gia tri |")
    L.append("|---|---|---|")
    L.append("| O1 | Do phu phat hien, alert dung (level>=" + str(MIN_LEVEL)
             + " + MITRE) | **" + res["O1_detection_coverage"]
             + "** (tran: " + res["O1_max_reachable"] + ") |")
    L.append("| O1b | Do phu tho — bat ky rule Instrument nao | " + res["O1b_coverage_raw"] + " |")
    L.append("| O2 | MTTD (giay) | **" + fmt(res["O2_MTTD_s"]) + "** |")
    L.append("| O3 | MTTC — thoi gian khong che (giay) | **" + fmt(res["O3_MTTC_s"]) + "** |")
    L.append("| O4 | Khai thac thanh cong (1=co, 0=khong) | " + fmt(res["O4_exploit_success"]) + " |")
    L.append("| O5 | So lenh hau khai thac chay duoc | " + fmt(res["O5_post_exploit_cmds"]) + " |")
    L.append("| O6 | Do day du bang chung | " + fmt(res["O6_evidence_completeness"]) + " |")
    L.append("| O7 | Do chinh xac canh bao (%) | " + fmt(res["O7_alert_precision_pct"]) + " |")
    L.append("| O7b | FP cua Instrument / gio (run nhieu) | " + fmt(res["O7_fp_per_hour"]) + " |")
    L.append("")
    L.append("Buoc phat hien duoc (alert dung): " + (", ".join(res["steps_hit"]) or "KHONG CO"))
    L.append("Buoc co rule Instrument fire: " + (", ".join(res["steps_hit_raw"]) or "KHONG CO"))
    L.append("Rule Instrument fire (" + str(res["instrument_rules_fired_n"]) + "): "
             + (", ".join(res["instrument_rules_fired"]) or "KHONG CO"))
    L.append("Alert trong cua so: " + str(res["alerts_in_window"])
             + "  |  alert dung: " + str(res["alerts_correct"])
             + "  |  dong JSON loi: " + str(res["alerts_unparsable"])
             + "  |  record ghep tu nhieu dong: " + str(res["alerts_repaired_multiline"]))
    L.append("")
    if correct:
        L.append("## Alert dung (theo thoi gian)")
        L.append("")
        L.append("| t-T0 (s) | rule | level | MITRE | mo ta |")
        L.append("|---|---|---|---|---|")
        t0 = parse_ts(res["T0"])
        for a in sorted(correct, key=lambda x: x["ts"])[:40]:
            L.append("| %s | %s | %d | %s | %s |" % (
                secs(t0, a["ts"]), a["rule_id"], a["level"],
                ",".join(a["mitre"]) or "-", a["desc"].replace("|", "/")))
    else:
        L.append("## Alert dung: KHONG CO")
        L.append("")
        L.append("Khong co alert nao thoa: rule thuoc Instrument v1.0, level >= "
                 + str(MIN_LEVEL) + ", co MITRE technique.")
        L.append("Day la ket qua ky vong cho trang thai Baseline va trang thai moi D.")
    return "\n".join(L)


def main():
    p = argparse.ArgumentParser(description="Tinh OEM O1..O7 tu artifact lab.")
    p.add_argument("--state", required=True, help="Ten trang thai, vd B-R03 / H1-R01 / D")
    p.add_argument("--alerts", required=True, help="Duong dan alerts.json")
    p.add_argument("--t0", required=True, help="T0 ISO UTC, vd 2026-11-18T15:56:49Z")
    p.add_argument("--ar", default=None, help="Duong dan active-responses.log")
    p.add_argument("--window", type=int, default=600, help="Cua so quan sat, giay (mac dinh 600)")
    p.add_argument("--exploit-success", type=int, default=None, choices=[0, 1],
                   help="O4: co dat shell khong (dem tu transcript)")
    p.add_argument("--post-cmds", type=int, default=None,
                   help="O5: so lenh hau khai thac chay duoc (dem tu transcript)")
    p.add_argument("--steps-with-artifact", type=int, default=None,
                   help="O6: so buoc S0-S6 co artifact du dung timeline (dem tu out/)")
    p.add_argument("--noise-alerts", default=None, help="alerts.json cua run nhieu (trang thai N)")
    p.add_argument("--noise-minutes", type=float, default=None, help="Do dai run nhieu, phut")
    p.add_argument("--json", default=None, help="Ghi ket qua ra file JSON")
    p.add_argument("--md", default=None, help="Ghi bao cao ra file Markdown")
    args = p.parse_args()

    res, correct = compute(args)
    txt = report(res, correct)

    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass
    print(txt)

    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(res, fh, ensure_ascii=False, indent=2)
        print("\n[ghi] " + args.json)
    if args.md:
        with open(args.md, "w", encoding="utf-8") as fh:
            fh.write(txt + "\n")
        print("[ghi] " + args.md)


if __name__ == "__main__":
    main()

