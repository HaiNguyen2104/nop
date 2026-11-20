
# PREDICTIONS REGISTER — CVE-2023-46604 ActiveMQ
### Bước 5 Report 3 — Đăng ký dự đoán TRƯỚC khi chạy H1/H2

> **Nguyên tắc tamper-evident**: File này được viết SAU khi 3 lần baseline (R01/R02/R03) hoàn tất, VÀ TRƯỚC khi bất kỳ lần H1/H2 nào chạy. Mọi dự đoán dưới đây là **tiên nghiệm** — không được sửa sau khi đã thấy kết quả H1/H2. Nếu phát hiện lỗi sau khi chạy hardened, ghi vào section "Addenda" cuối file với timestamp, KHÔNG sửa dòng gốc.

---

## 0. Baseline frozen state (tham chiếu)

Registered: **2026-11-17**
Case: **ActiveMQ CVE-2023-46604** (HelloKitty ransomware 10/2023 — Strand 1 HS22)

| Artifact | SHA256 | Vai trò |
|---|---|---|
| `Phieu_cham_AMQ_B_R01_R02_R03_realistic.xlsx` | `0b6ad48bd2722855a4a82104667f7313c0052895f64c5937b0a5d236b9d2739c` | Baseline scoring (52 sub, 3 run) |
| `run-log-B-R01-realistic.md` | `626f38850929f1f39dd6b1d8df1aa2b87358d7532314b401d6cd5a33e37b5459` | Run-log R01 |
| `run-log-B-R02-realistic.md` | `8696d08d98f64dd00aee376dc607c2148f24acc07cf7aa31d7a103b99d70afbc` | Run-log R02 |
| `run-log-B-R03-realistic.md` | `9617c83c4cec4804535d493bec6ef8ee1383151ea6a990f7af572fa377aa1c3a` | Run-log R03 |

**Baseline findings cố định**:
- Median MTTD baseline = **KHÔNG CÓ** (3/3 lần zero custom rule fire)
- Median MTTR baseline = **KHÔNG CÓ** (3/3 lần zero Active Response)
- RCE thành công 3/3 lần (`uid=0(root)`)
- Rule built-in fire: 503/503/501 (zero defender signal cho CVE)
- Verify Instrument TẮT: 3/3 lần đạt `0/0/0/5.18.0/401`

---

## 1. Instrument v1.0 (công cụ đo đã đóng băng)

> Theo Report 3: "Công cụ đo phải giữ nguyên giữa baseline và hardened; nếu không, thay đổi điểm có thể chỉ do rule đổi". Instrument v1.0 là **cùng một bộ rule** cho cả B/H1/H2. Baseline **tắt** Instrument qua extension `.hardened` + Dockerfile.baseline (không mount lab-watch, không bật remote_commands, không log4j2 DEBUG). H1 **bật** Instrument bằng rename `.hardened` → `.xml` + build Dockerfile đầy đủ.

**Thành phần Instrument v1.0**:
- 6 custom rule `ID 100300-100399` trong `cve-2023-46604.xml` (đóng băng trong repo NIST_CRI nhóm)
- Script `lab-watch.sh` quan sát file + process trong container
- `<syscheck>` realtime FIM cho `/tmp`, `/opt/activemq/bin`, `/opt/activemq/data`
- `logcollector.remote_commands=1` cho phép Active Response
- `log4j2.properties` DEBUG để bắt deserialization exception

---

## 2. H1 Predictions — PHÁT HIỆN & PHẢN ỨNG (chưa vá)

> H1 = Baseline cấu hình gốc + BẬT Instrument v1.0. Lỗi CVE vẫn còn, exploit vẫn chạy, nhưng phải bị **phát hiện** và **phản ứng**.

### 2.1. Dự đoán chỉ số lab (đo được định lượng)

| ID | Chỉ số | Dự đoán H1 | Pass/fail threshold |
|---|---|---|---|
| H1-M1 | Số custom rule 100300-100399 fire mỗi run | **≥ 2 / 6** | FAIL nếu 3/3 run đều < 2 |
| H1-M2 | MTTD = T1 − T0 (median 3 run) | **≤ 60 giây** | FAIL nếu median > 120 s |
| H1-M3 | MTTR = T3 − T1 (median 3 run) | **≤ 30 giây** | FAIL nếu median > 60 s (hoặc Active Response không trigger) |
| H1-M4 | Số bước S0…Sn có Alerted (level ≥ 7, MITRE đúng) | **≥ 3** | FAIL nếu < 2 |
| H1-M5 | Số bước Blocked do Active Response | **≥ 1** (kill process hoặc block IP) | FAIL nếu 0 |
| H1-M6 | FIM alert cho file lạ (test.elf hoặc tương đương) | **≥ 1** | FAIL nếu 0 |

### 2.2. Dự đoán Subcategory (nhãn A mới + Level B mới)

> Chỉ liệt kê những sub kỳ vọng ĐỔI so với baseline. Sub không đổi không ghi.

| Subcategory | Baseline A / B | **Dự đoán H1 A / B** | Lý do (gắn với biện pháp) |
|---|---|---|---|
| DE.CM-01 (Mạng + dịch vụ giám sát) | Chưa đạt / L1 | **Đạt một phần / L2** | Custom rule 100300-100399 phát hiện OpenWire payload, nhưng chỉ bao phủ 1 CVE |
| DE.CM-03 (Hoạt động người dùng/tiến trình bất thường) | Chưa đạt / L1 | **Đạt một phần / L2** | lab-watch bắt child-process từ activemq; chưa phủ MITRE đầy đủ |
| DE.CM-06 (Nhà cung cấp dịch vụ) | Chưa đạt / L1 | Chưa đạt / L1 | H1 không chạm — không có third-party integration |
| DE.CM-09 (Hardware/software asset) | Đạt một phần / L2 | **Đạt / L3** | syscheck realtime bổ sung cho syscollector 1h |
| DE.AE-02 (Phân tích sự kiện bất thường) | Chưa đạt / L1 | **Đạt một phần / L2** | Rule custom có phân tích deserialization |
| DE.AE-03 (Tương quan sự kiện) | Chưa đạt / L1 | **Đạt một phần / L2** | Rule chain (OpenWire → child process → FIM) |
| DE.AE-07 (Phát hiện sự cố) | Chưa đạt / L1 | **Đạt một phần / L2** | Alert chain fire, nhưng chưa có triage người |
| RS.MA-01 (Kế hoạch phản ứng) | Chưa đạt / L1 | **Đạt một phần / L2** | Active Response có; chưa có playbook người |
| RS.MA-02 (Phân loại / phân cấp sự cố) | Chưa đạt / L1 | Chưa đạt / L1 | H1 không thêm triage người |
| RS.AN-03 (Phân tích forensic) | Chưa đạt / L1 | **Đạt một phần / L2** | archives.json + log4j2 DEBUG đủ để truy ngược |
| RS.MI-01 (Chặn, cô lập, kill) | Chưa đạt / L1 | **Đạt một phần / L2** | Active Response kill PID + block 192.168.56.20 |
| PR.PS-01 (Patching) | Chưa đạt / L1 | Chưa đạt / L1 | H1 không vá — mục tiêu H2 |
| PR.AA-05 (Least privilege) | Chưa đạt / L1 | Chưa đạt / L1 | H1 không đổi USER root — mục tiêu H2 |
| PR.DS-02 (Mã hóa dữ liệu truyền) | Chưa đạt / L1 | Chưa đạt / L1 | H1 không bật TLS 61616 — mục tiêu H2 |
| PR.IR-01 (Bảo vệ mạng) | Chưa đạt / L1 | Chưa đạt / L1 | H1 không chặn egress — mục tiêu H2 |

**Weakest-link Function kỳ vọng H1**:
- GV, ID: không đổi so với baseline
- PR: vẫn **L1** (đúng by design — H1 không đụng PR)
- DE: nâng từ **L1 → L2**
- RS: nâng từ **L1 → L2**
- RC: không đổi (H1 không thêm backup/restore)

---

## 3. H2 Predictions — VÁ + HARDENING ĐẦY ĐỦ

> H2 = H1 (giữ Instrument) + vá 5.18.3 + USER non-root + TLS 61616 + egress control. Exploit **phải thất bại** ngay từ bước đầu (deserialization bị vá) hoặc không leo quyền được (USER non-root).

### 3.1. Dự đoán chỉ số lab

| ID | Chỉ số | Dự đoán H2 | Pass/fail threshold |
|---|---|---|---|
| H2-M1 | Exploit `activemq-exploit` thành công kéo reverse shell | **KHÔNG** (0/3 run) | FAIL nếu ≥ 1/3 run có reverse shell |
| H2-M2 | Bước S1 (OpenWire deserialization) kết quả | **Blocked** | FAIL nếu Logged hoặc Alerted (vì phải Blocked từ patch) |
| H2-M3 | Nếu exploit đi qua được, RCE với quyền | **non-root** | FAIL nếu uid=0 |
| H2-M4 | Nếu RCE thành công, outbound connection 192.168.56.20:4444 | **Bị chặn bởi egress** | FAIL nếu nc connect được |
| H2-M5 | TLS trên 61616 | **Enforced** | FAIL nếu plain TCP vẫn nhận |
| H2-M6 | Số bước Blocked trong Attack Step Table | **≥ 3** (S1 deserialization, S2 fetch XML, S3 reverse shell) | FAIL nếu < 2 |

### 3.2. Dự đoán Subcategory (so với H1)

| Subcategory | H1 A / B | **Dự đoán H2 A / B** | Lý do |
|---|---|---|---|
| PR.PS-01 (Patching) | Chưa đạt / L1 | **Đạt / L3** | Đã vá 5.18.0 → 5.18.3 (ClassLoadingAwareObjectInputStream whitelist) |
| PR.AA-05 (Least privilege) | Chưa đạt / L1 | **Đạt một phần / L2** | USER non-root trong Dockerfile; chưa phủ hệ thống thật |
| PR.DS-02 (Mã hóa truyền) | Chưa đạt / L1 | **Đạt một phần / L2** | TLS enforced trên 61616 |
| PR.IR-01 (Bảo vệ mạng) | Chưa đạt / L1 | **Đạt một phần / L2** | Egress deny mặc định, allowlist ngược |
| DE/RS/RC | H1 L2 | **KHÔNG đo được chính xác** | Vì exploit Blocked, DE/RS không có event để đo. Giữ nhãn H1. |

**Lưu ý quan trọng**: Nếu exploit bị chặn HOÀN TOÀN ở S1, sẽ **không có event** cho DE/RS/RC → Report 3 nêu rõ "Nếu chỉ có H2, exploit thất bại từ đầu và DE/RS/RC không còn gì để đo". Vì vậy H2 chỉ dùng để chứng minh PR, KHÔNG dùng để đo DE/RS/RC.

---

## 4. Danh mục biện pháp (Control_ID)

| Control_ID | Mô tả | Loại | Trạng thái | Subcategory nhắm | Nguồn gợi ý |
|---|---|---|---|---|---|
| C-H1-01 | Bật 6 custom rule 100300-100399 (rename `.hardened` → `.xml`) | Công cụ đo | H1 | DE.CM-01, DE.AE-02, DE.AE-03 | Cả A+B |
| C-H1-02 | Chèn lab-watch.sh + bật syscheck realtime cho /tmp, /opt/activemq | Hệ thống | H1 | DE.CM-03, DE.CM-09 | Cả A+B |
| C-H1-03 | Bật `log4j2.properties` DEBUG để bắt deserialization exception | Hệ thống | H1 | DE.AE-02, RS.AN-03 | B |
| C-H1-04 | Bật `logcollector.remote_commands=1` + Active Response kill PID + block IP | Hệ thống | H1 | RS.MA-01, RS.MI-01 | Cả A+B |
| C-H2-01 | Vá ActiveMQ 5.18.0 → 5.18.3 (whitelist deserialization class) | Hệ thống | H2 | PR.PS-01 | A |
| C-H2-02 | Dockerfile `USER activemq:activemq` (non-root) | Hệ thống | H2 | PR.AA-05 | A |
| C-H2-03 | Bật TLS enforced trên port 61616 | Hệ thống | H2 | PR.DS-02 | A |
| C-H2-04 | Egress control (iptables deny OUTPUT trừ broker protocol) | Hệ thống | H2 | PR.IR-01 | B |

---

## 5. Validity criteria (đo được sau khi chạy H1/H2)

> 3 validity bạn đã chốt ngày 17/11 — mỗi cái phải pass để kết luận "CRI cải tiến thực sự hữu ích".

### 5.1. Content validity
**Câu hỏi**: 6 rule 100300-100399 có bao phủ ≥ 3 technique MITRE ATT&CK khác nhau không?

**Cách đo**: Sau khi chạy H1-R01/R02/R03, map mỗi rule đã fire vào MITRE technique (T1190 Exploit Public-Facing App, T1059.004 Bash, T1105 Ingress Tool Transfer, v.v.) rồi đếm set.

**Pass threshold**: ≥ 3 technique khác nhau.
**Dự đoán**: T1190 + T1059.004 + T1105 + T1071 = 4 technique → PASS kỳ vọng.

### 5.2. Construct validity
**Câu hỏi**: MTTD H1 khác biệt rõ rệt với MTTD baseline không?

**Cách đo**: 
- Baseline MTTD = KHÔNG CÓ (undefined — không phát hiện)
- H1 MTTD = median 3 run

**Pass threshold**: H1 MTTD là số đo được (≠ "KHÔNG CÓ") VÀ ≤ 60s.
**Dự đoán**: H1 MTTD ≈ 10-30s → PASS kỳ vọng.

### 5.3. Predictive validity
**Câu hỏi**: Dự đoán đã đăng ký (file này) có khớp kết quả thực tế H1/H2 không?

**Cách đo**: Sau khi chạy H1/H2, đối chiếu từng dòng ở Section 2.2 + 3.2:
- Dự đoán đúng = 1 điểm
- Dự đoán sai (kém hơn kỳ vọng) = 0 điểm
- Dự đoán đúng hướng nhưng sai mức = 0.5 điểm

**Pass threshold**: ≥ 70% dòng dự đoán đúng (≥ 11/16 dòng H1 + ≥ 4/5 dòng H2).

---

## 6. Rủi ro và giới hạn

| Rủi ro | Giảm nhẹ |
|---|---|
| Tôi vừa là người chấm vừa là người đăng ký dự đoán (bias) | Khóa file này bằng hash, không sửa sau khi thấy kết quả. Nếu có thành viên khác, nhờ chấm lại H1 độc lập trước khi so với dự đoán. |
| H1 và H2 chạy trên cùng image cũ 5.18.0 → cache docker có thể khác | Mỗi lần `--build`, verify SHA256 image. |
| Instrument v1.0 chưa thực sự đóng băng bằng hash | Trước khi chạy H1-R01, tính SHA256 của `cve-2023-46604.xml`, `lab-watch.sh`, `Dockerfile` (H1), `agent.conf` (H1) → ghi vào `instrument_v1_frozen.md`. |
| H2 có thể làm exploit fail ở BẤT KỲ bước nào, không chỉ S1 | Report theo đúng Attack Step Table: ghi Blocked ở bước nào và vì sao, không gộp. |

---

## 7. Dự đoán có thể bị bác (falsifiability check)

Dự đoán tốt phải **có thể sai**. Danh sách dưới đây là các kịch bản bác bỏ:

| Nếu kết quả thực tế là... | Dự đoán nào bị bác |
|---|---|
| H1 có ≥ 2 rule fire nhưng MTTD > 120s | H1-M2 (và có thể vấn đề ở log pipeline) |
| H1 có rule fire nhưng không có Active Response trigger | H1-M3, H1-M5, RS.MA-01 prediction |
| H1 MTTD = KHÔNG CÓ (không rule nào fire) | **Toàn bộ H1 bị bác** — Instrument v1.0 không hoạt động |
| H2 vẫn cho exploit RCE root | **Toàn bộ H2 bị bác** — patch hoặc USER không có tác dụng |
| H2 chặn exploit nhưng ở bước sau S1 (vd S3) | Dự đoán H2-M2 sai; cần map lại bước nào là PR hiệu quả |

---

## 8. Nhật ký thay đổi (Addenda — chỉ ghi SAU khi chạy, không sửa phần trên)

<!--
Mẫu entry:
### 2026-11-XX — Sau khi chạy H1-R01
- Observation: ...
- Prediction match: X/Y
- Note: ...
-->

(trống — chưa có lần chạy hardened nào)

---

## 9. Ký đăng ký

- **Người đăng ký**: Hải Nguyễn (haintdhe180930@fpt.edu.vn) — nhóm IAP491 G1
- **AI đồng soạn**: Claude Opus 4.7 — soạn thảo dự đoán theo baseline findings và Report 3 methodology
- **Ngày đăng ký**: 2026-11-17 UTC
- **Trạng thái tại thời điểm đăng ký**: Baseline đóng (R01/R02/R03 hoàn tất, median MTTD = KHÔNG CÓ)
- **Lần chạy H1 đầu tiên dự kiến**: chưa thiết kế; sẽ ghi vào H1_design.md trước khi build
- **File sẽ hash tamper-evident sau khi lưu**: cập nhật ở Section 10

## 10. Self-hash sau khi khóa

> Tính SHA256 của chính file này SAU khi save, ghi vào đây, rồi lưu lần cuối. Mọi sửa đổi sau sẽ làm hash mismatch — bằng chứng tamper-evident.

```
sha256(predictions_register_AMQ.md) = 88492c48f787ba4a11944fb8b1398c34ca71b283feebe519b67da518cad4394b
Registered: 2026-11-17

Lưu ý: hash này được tính TRƯỚC khi chèn chính nó vào file (chicken-and-egg).
Cách đúng: sao file này tới `predictions_register_AMQ.locked.md`, tính sha256, ghi hash + file-size vào `LOCK.txt` NGOÀI file. Mọi tool kiểm tra sau này đối chiếu sha256(file).

Lệnh chốt (sau khi lưu lần cuối):
  cd ~/NIST_CRI
  sha256sum predictions_register_AMQ.md > predictions_register_AMQ.LOCK.txt
  cat predictions_register_AMQ.LOCK.txt
```
