# Chuẩn bị cho ví và nguồn tiền thanh toán — Ticket Platform

| | |
|---|---|
| Phiên bản | 0.1 DRAFT, 2026-10-19 |
| Tính chất | **Định hướng kiến trúc và danh sách việc chuẩn bị.** Không phải thiết kế chi tiết của ví. Không phải tư vấn pháp lý |
| Mục tiêu | App đặt vé về sau có thể thành ví riêng (nạp tiền, dùng số dư) và có thể thanh toán từ thẻ tín dụng, thẻ ghi nợ, tài khoản thanh toán của các ngân hàng khác, mà không phải đập đi làm lại lõi vé hay Identity |
| Đi kèm | `identity-service-design.md` (mục 5.5, 7.6), `identity-schema-wallet-ready.sql`, `passenger-consent-kyc-proposal.sql` |
| Căn cứ baseline | SRS EP-06-F-004, EP-07-F-001..008, BR-039..041, BR-069, BR-072, BR-085, OS-06, OS-10, OS-11; 02-DATABASE-DESIGN §3.6 `order`, §3.14 `payment` |

---

## 0. Tóm tắt

1. **Giữ tiền của khách là bước ngoặt về pháp lý, không chỉ là một tính năng.** Ví điện tử là dịch vụ trung gian thanh toán, cần giấy phép và điều kiện vốn, hệ thống, đối soát. Mô hình pháp lý (D-9) phải chốt trước khi thiết kế chi tiết bất kỳ số dư nào (mục 2).
2. **Thứ tự đề xuất: liên kết nguồn tiền trước, ví sau.** Thanh toán từ thẻ và tài khoản ngân hàng liên kết (tiền nằm ở ngân hàng, mình là bên thu) đem lại phần lớn giá trị cho khách mà chưa phải giữ số dư (mục 9).
3. **Ví là một bounded context mới** (`wallet-service`, DB riêng, sổ cái bút toán kép), **cắm vào `payment-service` như một PSP nội bộ**. `ticket-core` vẫn chỉ nhìn thấy `PaymentIntent`, nên không phải đổi (mục 3).
4. **Nguồn tiền (thẻ, tài khoản ngân hàng) là một năng lực riêng** theo mẫu adapter, cùng kiểu với Partner Gateway nhưng ngược chiều: lần này mình gọi ngân hàng (mục 5).
5. **Identity chỉ thêm phần xác nhận giao dịch, PIN, gắn thiết bị.** Số dư, hạn mức, mức KYC không nằm ở Identity (mục 6).
6. **KYC đổi thời hạn giữ dữ liệu:** hồ sơ nhận biết khách hàng giữ 05 năm, khác 12 tháng của giấy tờ hành khách ở baseline (mục 7).
7. **Việc nên làm ngay trong MVP là các điểm móc rẻ** (mục 8). Chưa xây số dư, nạp, rút, lưu thẻ.

---

## 1. Giả định về yêu cầu

- "Ví riêng có điểm nạp vào" được hiểu là: khách nạp tiền vào số dư ví trong app, rồi dùng số dư để mua vé và dịch vụ khác. Điểm nạp có thể là ứng dụng ngân hàng, chuyển khoản VietQR, và có thể là quầy. Nếu "điểm" nghĩa là điểm thưởng thì đó là một bài toán nhẹ hơn (phương án C ở mục 2).
- Nguồn tiền thanh toán: thẻ tín dụng, thẻ ghi nợ, liên kết tài khoản thanh toán ngân hàng.
- Chỉ VND. SRS đang xếp thanh toán quốc tế và thẻ quốc tế ngoài phạm vi Phase 1 (OS-10, R3), và đổi điểm lấy vé ở R3 (OS-11).
- Đây là định hướng để không đóng cửa tương lai. Mọi con số về hạn mức, thời hạn, vốn là tham số hoặc điều kiện cần pháp chế và kế toán xác nhận.

---

## 2. Pháp lý: việc đầu tiên cần chốt

Mình không phải luật sư. Các điểm dưới đây lấy từ bài báo và trang tổng hợp luật, **chưa đối chiếu văn bản gốc**. Pháp chế cần xác nhận trước khi dựa vào.

| Chủ đề | Điều đã tra được | Ảnh hưởng thiết kế |
|---|---|---|
| Cấp phép ví điện tử | Nghị định 52/2024/NĐ-CP: tổ chức cung ứng ví điện tử cần vốn điều lệ thực góp tối thiểu 50 tỷ đồng, có đề án được duyệt, giải pháp kỹ thuật đạt an toàn hệ thống thông tin cấp độ 3, và khách có tài khoản ở nhiều ngân hàng phải được xử lý qua tổ chức chuyển mạch tài chính được NHNN cấp phép | Tự làm ví là dự án có giấy phép, không chỉ dự án phần mềm |
| Xác thực sinh trắc | Quyết định 2345/QĐ-NHNN (hiệu lực 01/07/2024): chuyển tiền trực tuyến trên 10 triệu đồng mỗi giao dịch, hoặc tổng trong ngày trên 20 triệu đồng, phải xác thực sinh trắc. Cũng yêu cầu trước giao dịch đầu tiên trên app và khi đổi thiết bị. Bài báo chỉ nêu rõ nạp ví trên 10 triệu, chưa nêu hạn mức riêng cho ví | Identity cần khoá gắn thiết bị có xác minh sinh trắc và gắn thiết bị (đã thiết kế). Ngưỡng là tham số, cần xác định mức áp dụng cho ví của mình |
| Lưu hồ sơ | Luật Phòng, chống rửa tiền 2022, Điều 38: hồ sơ nhận biết khách hàng và hồ sơ giao dịch lưu 05 năm kể từ ngày kết thúc giao dịch, đóng tài khoản hoặc ngày báo cáo | Không dùng chung vòng đời 12 tháng của giấy tờ hành khách (mục 7) |

### Ba mô hình để cân nhắc

| | A. Tự cấp phép | B. Hợp tác đơn vị đã có phép | C. Credit hoặc điểm nội bộ, không rút được |
|---|---|---|---|
| Ai giữ tiền | Mình, tại tài khoản đảm bảo | Ngân hàng hoặc ví đối tác | Không có tiền của khách, chỉ có nghĩa vụ phục vụ (vé) |
| Giấy phép | Cần | Đối tác cần, mình là đại lý hoặc kênh | Cần hỏi pháp chế có thuộc diện ví hay không |
| Thời gian | Dài nhất | Trung bình | Ngắn nhất |
| Kiểm soát trải nghiệm | Cao nhất | Phụ thuộc đối tác | Cao |
| Gánh nặng vận hành | Đối soát, an toàn cấp 3, báo cáo, rửa tiền | Đối soát với đối tác | Thấp |
| Đề xuất | Chỉ khi có chiến lược dài hạn rõ ràng | **Nên cân nhắc đầu tiên** | Chỉ cho trường hợp hẹp, sau khi pháp chế xác nhận |

**Đề xuất kiến trúc bất kể chọn mô hình nào:** đặt sau một cổng `WalletProvider` để A, B, C đều cắm vào được. Khi đó quyết định pháp lý không làm đổi `ticket-core`, `payment-service` hay Identity.

Một điểm đáng chú ý ngay trong MVP: SRS đã có số dư dạng credit (công nợ dương cho advertiser khi chuyển khoản thừa, feature thanh toán quảng cáo bước 4b). Đây là mầm của sổ cái số dư. Nên đi qua một giao diện nhỏ dùng chung để sau này thay thế bằng ví thật (mục 8).

---

## 3. Kiến trúc đề xuất

```mermaid
graph TB
    subgraph CLIENT["Client"]
        APP["App va Web"]
        POS["POS quay"]
    end

    subgraph CORE["Cum loi ve - ticket-core"]
        ORD["order va payment intent<br/>BC-07"]
        PASS["passenger BC-08<br/>ho so, consent, KYC"]
    end

    subgraph PAYSVC["payment-service - ACL toi moi ben thu ba"]
        PI["PaymentIntent thong nhat"]
        PM["Payment Method<br/>the token, lien ket tai khoan, mandate"]
        ADP["Adapter nguon tien<br/>the, tai khoan ngan hang, chuyen khoan"]
    end

    subgraph WAL["wallet-service - moi, DB rieng"]
        ACC["Tai khoan vi va han muc"]
        LED[("So cai but toan kep<br/>chi ghi them")]
        WP["WalletProvider<br/>A tu cap phep, B doi tac, C credit"]
    end

    subgraph IDN["identity-service"]
        STEP["Xac nhan giao dich<br/>assertion gan txn_hash"]
    end

    subgraph RISK["Rui ro va tuan thu"]
        AML["Giam sat giao dich, canh bao, bao cao"]
        REC["Doi soat T+1"]
    end

    subgraph EXT["Ben ngoai"]
        BANK["Ngan hang: Techcombank, GPBank, ..."]
        ACQ["Acquirer va cong the"]
        NAPAS["Chuyen mach NAPAS"]
        EKYC["Nha cung cap eKYC, VNeID"]
    end

    APP --> ORD
    POS --> ORD
    ORD --> PI
    PI -- "PSP_TYPE = WALLET" --> WP
    PI -- "PSP_TYPE = CARD, BANK_DEBIT" --> ADP
    PM --> ADP
    ADP --> BANK
    ADP --> ACQ
    ADP --> NAPAS
    WP --> ACC
    ACC --> LED
    WP -. "nap tu nguon tien" .-> ADP
    APP -. "xin challenge, ky giao dich" .-> STEP
    PI -. "verify assertion bang JWKS" .-> STEP
    PASS -. "muc KYC, han muc" .-> ACC
    PASS --> EKYC
    LED --> REC
    ADP --> REC
    ACC --> AML

    style WAL fill:#e8f4ff,stroke:#1971c2,stroke-width:2px
    style IDN fill:#fff3bf,stroke:#e8590c
    style PAYSVC fill:#e6fcf5,stroke:#099268
    style EXT fill:#f3f0ff,stroke:#6741d9
```

### Các thành phần

| Thành phần | Trách nhiệm | Ghi chú |
|---|---|---|
| `payment-service` (có sẵn, BC-07 ACL) | `PaymentIntent` thống nhất, gọi PSP, IPN, truy vấn trạng thái, hoàn tiền, đối soát | Thêm `psp_type` mới: `WALLET`, `CARD`, `BANK_DEBIT`. `psp_provider` đã có cột `psp_type` |
| Payment Method (module trong payment-service) | Nguồn tiền đã liên kết của khách: token thẻ, liên kết tài khoản ngân hàng, ủy quyền trích nợ | Không lưu số thẻ, CVV. Chỉ token, 4 số cuối, hạn, thương hiệu |
| `wallet-service` (mới) | Tài khoản ví, giữ tiền (hold), ghi nhận (capture), nạp, rút, hạn mức theo mức KYC | DB riêng (`PG-WALLET`). Không ai ghi thẳng vào sổ cái ngoài API của ví |
| Sổ cái (module trong wallet) | Bút toán kép chỉ ghi thêm. Số dư là dẫn xuất | Khác `payment_ledger` của baseline: đó là sổ giao dịch PSP, không phải sổ tài khoản người dùng |
| KYC/CDD (module trong passenger) | Kết quả xác minh, mức KYC, dữ liệu nhận biết khách hàng | Đề xuất DDL `kyc_record`. Có thể tách thành service sau |
| Rủi ro và rửa tiền | Giám sát giao dịch, giới hạn tốc độ nạp và chi, cảnh báo | Nối với điểm rủi ro hiện có của chính sách chống đầu cơ (BR-250) |

---

## 4. Nguyên tắc thiết kế cho phần tiền

1. **Tiền là số nguyên** (`bigint`, đơn vị đồng) kèm `currency`. Baseline đã làm đúng như vậy.
2. **Sổ cái bút toán kép, chỉ ghi thêm.** Mỗi giao dịch có tổng nợ bằng tổng có. Sửa sai bằng bút toán đảo, không sửa dòng cũ. Số dư là dẫn xuất, có bản chụp định kỳ để đọc nhanh.
3. **Idempotency ở mọi lệnh tiền** (ADR-06). Bút toán duy nhất theo `(mã giao dịch, chân bút toán)`.
4. **Giữ rồi ghi nhận (hold rồi capture).** Khi khách giữ ghế, ví giữ tiền cùng thời hạn (BR-085: thử lại không gia hạn). Xác nhận thì ghi nhận, hết hạn thì nhả. Cùng mô hình authorize rồi capture của thẻ.
5. **Timeout là trạng thái hợp lệ** (BR-041 `PAYMENT_UNKNOWN`). Mọi adapter nguồn tiền bắt buộc có truy vấn trạng thái. Lần này mình là bên gọi ngân hàng, nên cùng bài toán mình đã bàn với đối tác nhưng đảo chiều.
6. **Đối soát là sự thật cuối cùng.** T+1 với từng ngân hàng và cổng thẻ. Với mô hình A hoặc B, số dư ví phải khớp với tiền ở tài khoản đảm bảo.
7. **Không lưu số thẻ.** Dùng tokenization của acquirer hoặc PSP, nhập thẻ ở trang hoặc ô nhập do họ host, để phạm vi PCI DSS nhỏ nhất. Xác thực 3-D Secure 2 cho thẻ. Mức PCI cụ thể cần nhà cung cấp và QSA xác nhận.
8. **Hoàn tiền về đúng nguồn** (BR-069) mở rộng: nguồn có thể là ví, khi đó hoàn là bút toán tức thời. Hoàn về thẻ hay tài khoản vẫn theo PSP.
9. **Tách nhiệm vụ:** `ticket-core` không ghi sổ cái. Mọi thay đổi số dư đi qua API ví, có `Idempotency-Key` và (với thao tác của người dùng) assertion xác nhận giao dịch.
10. **Fail-closed** cho thao tác tiền khi không xác nhận được (Redis, Identity, ví không sẵn sàng).

---

## 5. Nguồn tiền

| Nguồn | Cách tích hợp | Lưu gì | Điểm cần quyết |
|---|---|---|---|
| Thẻ quốc tế (Visa, Mastercard, JCB) | Acquirer hoặc PSP, trang nhập thẻ do họ host, 3-D Secure 2, token mạng | Token, thương hiệu, 4 số cuối, hạn | SRS đang xếp R3 (OS-10). Phí, tỷ lệ chargeback |
| Thẻ nội địa (NAPAS) | Qua cổng thanh toán hoặc PSP, OTP do ngân hàng phát hành | Token nếu ngân hàng hỗ trợ | Ngân hàng nào hỗ trợ lưu thẻ để thanh toán một chạm |
| Liên kết tài khoản thanh toán ngân hàng (trích nợ) | Mỗi ngân hàng một adapter. Liên kết bằng OTP của ngân hàng, lưu mã liên kết và ủy quyền trích nợ | Mã liên kết, bằng chứng đồng ý, trạng thái | Ngân hàng đầu tiên (Techcombank hay GPBank). Kết nối trực tiếp hay qua chuyển mạch |
| Nạp bằng chuyển khoản | Tài khoản định danh ảo theo người dùng hoặc theo lệnh nạp, kèm VietQR; nhận thông báo hoặc sao kê để ghi có | Mã tham chiếu, sao kê | Mô hình A hay B quyết định nơi mở tài khoản đảm bảo |
| Nạp tiền mặt tại quầy | Chỉ nếu pháp lý cho phép | Giao dịch trong ca | Rủi ro rửa tiền cao nhất. BR-072 đã cấm hoàn tiền mặt cho vé online vì lý do này, nên nạp tiền mặt cần hạn mức và duyệt |

### Giao diện chung cho adapter nguồn tiền

```
PaymentSourceProvider
  linkInit(user, sourceType)          -> bước liên kết, có thể cần OTP của ngân hàng
  linkConfirm(linkId, proof)          -> token hoặc mã liên kết
  unlink(linkId)
  debit(linkId, amount, idempotencyKey, ref)   -> SUCCESS | FAILED | UNKNOWN
  queryStatus(ref)                    -> bắt buộc, vì UNKNOWN là trạng thái hợp lệ
  refund(originalRef, amount, idempotencyKey)
```

Quan hệ với nền tảng kênh đã thiết kế: kênh bán là **ngân hàng gọi vào mình** (mình là nhà cung cấp, qua Partner Gateway). Nguồn tiền là **mình gọi ngân hàng** (mình là bên thu). Cùng một ngân hàng có thể đóng cả hai vai. Nên dùng chung hồ sơ đối tác nhưng giữ hai năng lực tách biệt để thay đổi hợp đồng hay phiên bản của bên này không làm hỏng bên kia.

---

## 6. Tác động lên Identity

| Nhu cầu của ví | Identity cung cấp | Ví hoặc payment làm | Đã có chỗ ở |
|---|---|---|---|
| Xác nhận đúng giao dịch này | Challenge gắn `txn_hash`, xác minh PIN hoặc chữ ký khoá thiết bị, cấp assertion 120 giây dùng một lần | Chọn tier theo số tiền, KYC, rủi ro. Kiểm tra assertion bằng JWKS, `txn_hash`, `jti` | Design §5.5, §7.6 |
| Thiết bị đã gắn, xác minh sinh trắc | `credential_key` loại `DEVICE_KEY`, API binding | Hạ hạn mức khi thiết bị mới | Design §8.3, sự kiện `identity.device.bound.v1` |
| PIN thanh toán | `credential_pin` (băm có pepper, khoá khi sai) | Không bao giờ nhìn thấy PIN | `identity-schema-wallet-ready.sql` |
| Đổi SĐT, nghi hoán đổi SIM | Sự kiện `identity.user.contact_changed.v1`, `identity.credential.changed.v1` | Tạm khoá rút tiền, hạ hạn mức | Design §9 |
| Mức xác thực của phiên | Claim `acr`, `auth_time` | Yêu cầu `acr` tối thiểu theo tier | Design §5.1 |
| Chống giả mạo `X-User-Id` | (Quyết định D-2) | Với route tiền, bắt buộc internal JWT 60 giây | Design §11.2 |
| Tài khoản chỉ đăng nhập social | Từ chối dùng ví khi chưa có SĐT đã xác thực (policy `verifyBeforeFirstHold`) | | Design §6 |

**Identity không làm:** quyết hạn mức, giữ mức KYC, biết số dư, biết nội dung giao dịch ngoài `txn_hash`. Nhờ đó Identity không phải thay đổi khi chính sách ví đổi.

---

## 7. KYC và dữ liệu cá nhân

- **Mức KYC** (đề xuất): L0 chưa xác thực, L1 SĐT đã xác thực OTP, L2 eKYC bằng chip CCCD và khuôn mặt (hoặc VNeID khi SRS đưa vào phạm vi, OS-06). Hạn mức theo mức là tham số hệ thống ở BC-20, không hard-code, và con số do bộ phận tuân thủ quyết định.
- **Thời hạn giữ khác nhau:** `passenger_document` xoá sau 12 tháng kể từ chuyến cuối. Hồ sơ nhận biết khách hàng của ví phải giữ 05 năm kể từ khi kết thúc giao dịch hoặc đóng tài khoản (Điều 38, cần pháp chế xác nhận). Vì vậy `kyc_record` là bảng riêng, có `retain_until`, ảnh giấy tờ cho KYC nằm ở bucket MinIO có chính sách giữ riêng, không dùng chung với ảnh giấy tờ đi tàu.
- **Consent riêng:** thêm mục đích `WALLET_TERMS` và `EKYC_PROCESSING` vào `consent_purpose`. Dữ liệu sinh trắc là dữ liệu nhạy cảm theo NĐ13, cần xác nhận yêu cầu cụ thể với pháp chế.
- **Nơi lưu:** vẫn là passenger, theo quyết định ở design Identity mục 2. Nếu KYC lớn lên, tách thành `kyc-service` mà không động đến Identity.

---

## 8. Việc nên làm ngay trong MVP (rẻ, không hối tiếc)

| # | Việc | Ở đâu | Công sức |
|---|---|---|---|
| 1 | Giữ `psp_type` mở trong `psp_provider`, không hard-code danh sách phương thức ở ứng dụng | payment-service | Rất nhỏ |
| 2 | Kiểm tra một đơn có nhiều `PaymentIntent` thanh toán (baseline đã có quan hệ 1-N) và hoàn tiền tính theo từng intent, để sau này trả một phần bằng ví, một phần bằng thẻ | order, payment | Nhỏ, chủ yếu là kiểm thử |
| 3 | Hoàn tiền giữ nguyên tắc "đúng nguồn" ở mức intent (BR-069), có chỗ cho nguồn `WALLET` | refund | Nhỏ |
| 4 | Mọi cột tiền của module mới (kể cả credit quảng cáo) dùng `bigint` và `currency` | ads, mọi module mới | Rất nhỏ |
| 5 | Khoản credit dạng số dư (credit quảng cáo, hoàn thành credit nếu có) đi qua một giao diện nội bộ nhỏ `StoredValueAccount`, để sau này thay bằng ví | ads, refund | Nhỏ đến vừa. Chỉ làm nếu thật sự có hai chỗ dùng |
| 6 | Các điểm móc Identity ở design mục 11.1 (`acr`, `auth_time`, khối policy tắt, mã lỗi, tên sự kiện) | identity | Rất nhỏ |
| 7 | Passenger: `consent_record`, `kyc_record`, `birth_year`, `date_of_birth_enc` | passenger | Vừa, đã có DDL đề xuất |
| 8 | Cờ tính năng `wallet.enabled` ở BC-20, mặc định tắt | masterdata | Rất nhỏ |
| 9 | Đặt trước tiền tố tên topic `wallet.*` và `paymentmethod.*` trong quy ước đặt tên, chưa tạo | tài liệu chuẩn | Rất nhỏ |
| 10 | Hỏi kế toán: tiền nạp ví có phải doanh thu không, ghi nhận khi nào, hoá đơn VAT khi nào | kế toán | Nhỏ, nhưng ảnh hưởng thiết kế sổ cái |

**Chưa làm:** số dư, nạp, rút, liên kết ngân hàng, lưu thẻ, bất kỳ thứ gì giữ tiền của khách.

---

## 9. Lộ trình gợi ý

| Bước | Nội dung | Ghi chú |
|---|---|---|
| W0 (cùng MVP) | Các điểm móc ở mục 8 | Không có tính năng mới cho khách |
| W1 | Chốt D-9 (mô hình pháp lý), chọn nhà cung cấp eKYC, chọn ngân hàng đầu tiên | Việc của pháp chế, tuân thủ, kinh doanh. Chưa cần code |
| W2 | **Liên kết nguồn tiền, chưa có số dư:** thẻ nội địa hoặc một ngân hàng liên kết để thanh toán một chạm. Bật `pin`, `stepUp`, `deviceBinding` | Tiền nằm ở ngân hàng, mình là bên thu như hiện tại. Đây là bước đem lại giá trị sớm nhất với rủi ro pháp lý thấp nhất |
| W3 | Ví theo mô hình đã chọn (B hoặc A hoặc C), nạp và dùng số dư, KYC L2, đối soát đầy đủ, giám sát rửa tiền | Đây mới là nơi cần sổ cái và giấy phép |
| W4 | Rút tiền về ngân hàng, thẻ quốc tế, ví cho kênh đối tác | Rủi ro cao nhất, làm sau cùng |

---

## 10. Rủi ro chính

| Rủi ro | Giảm thiểu |
|---|---|
| Giấy phép, thời gian cấp, thay đổi quy định | Đặt sau `WalletProvider`, bắt đầu từ mô hình B hoặc W2 không giữ tiền |
| Chiếm đoạt tài khoản, hoán đổi SIM, tài khoản trung gian rửa tiền | Gắn thiết bị, xác nhận giao dịch, hạ hạn mức thiết bị mới 24 giờ, giám sát giao dịch, giới hạn tốc độ nạp và chi |
| Lệch tiền, lệch đối soát | Sổ cái bút toán kép, đối soát T+1, truy vấn trạng thái cho mọi `UNKNOWN`, màn xử lý lệch cho kế toán (mở rộng EP-07-F-009) |
| Chi phí tuân thủ (an toàn cấp 3, PCI, báo cáo) | Dùng hosted fields để thu hẹp PCI, đưa vào ước lượng từ W1 |
| Độ phức tạp tăng đột ngột cho đội | Làm theo bước W0 đến W4, mỗi bước có giá trị riêng |

---

## 11. Câu hỏi mở

| # | Câu hỏi | Ai trả lời |
|---|---|---|
| D-9 | Mô hình pháp lý của ví: A, B hay C? | Pháp chế, ban lãnh đạo |
| W-1 | Ngân hàng đầu tiên cho liên kết trực tiếp, và có kết nối trực tiếp hay qua chuyển mạch? | Kinh doanh, kỹ thuật tích hợp |
| W-2 | Nhà cung cấp eKYC và có đưa VNeID vào (SRS OS-06 đang ở R3) | Sản phẩm, tuân thủ |
| W-3 | Hạn mức theo mức KYC, ngưỡng xác thực sinh trắc áp dụng cho ví của mình | Tuân thủ |
| W-4 | Thẻ quốc tế khi nào (SRS OS-10 đang ở R3)? | Sản phẩm |
| W-5 | Kế toán ghi nhận tiền nạp, hoàn tiền vào ví, hoá đơn VAT thế nào? | Kế toán trưởng |
| W-6 | Có cho nạp tiền mặt tại quầy không? | Pháp chế, vận hành |

---

## Nguồn

- [Tổ chức cung ứng ví điện tử phải có vốn tối thiểu 50 tỷ đồng, VnEconomy](https://vneconomy.vn/to-chuc-cung-ung-vi-dien-tu-phai-co-von-toi-thieu-50-ty-dong.htm) (tóm tắt Nghị định 52/2024/NĐ-CP)
- [Chính thức từ 1/7/2024, chuyển tiền trên 10 triệu đồng phải xác thực bằng khuôn mặt, vân tay, Tạp chí Công Thương](https://tapchicongthuong.vn/chinh-thuc-tu-1-7-2024--chuyen-tien-tren-10-trieu-dong-phai-xac-thuc-bang-khuon-mat--van-tay-122879.htm) (tóm tắt Quyết định 2345/QĐ-NHNN)
- [Điều 38 Luật Phòng, chống rửa tiền 2022](https://hethongphapluat.com/luat-phong-chong-rua-tien-2022/dieu-38)
- [Toàn văn Nghị định 52/2024/NĐ-CP, Thư viện Pháp luật](https://thuvienphapluat.vn/van-ban/Tien-te-Ngan-hang/Decree-52-2024-ND-CP-regulations-on-cashless-payments-613117.aspx?tab=1) (chưa đọc nội dung, nên đối chiếu)
- Project docs: 04-SRS (BR-039..041, BR-069, BR-072, BR-085, BR-250, OS-06, OS-10, OS-11), 02-DATABASE-DESIGN §3.6, §3.14
