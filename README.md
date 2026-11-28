# Flow2API (Bản Việt hóa + Guided Google Login)

<div align="center">

[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.8%2B-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/fastapi-0.119.0-green.svg)](https://fastapi.tiangolo.com/)
[![Docker](https://img.shields.io/badge/docker-supported-blue.svg)](https://www.docker.com/)

**Dịch vụ API tương thích chuẩn OpenAI và Gemini cho Google Flow (Veo 3.1, Omni 1.2 Flash, Nano Banana), giao diện tiếng Việt mặc định kèm luồng đăng nhập Google tự động lấy Cookie.**

*(Fork từ [TheSmallHanCat/flow2api](https://github.com/TheSmallHanCat/flow2api))*

</div>

## ✨ Tính năng chính

- 🎨 **Tạo ảnh**: Text-to-Image / Image-to-Image / chỉnh sửa ảnh liên tiếp (**Nano Banana 2.1**, **Nano Banana 2 Lite**).
- 🎬 **Tạo video**: Text-to-Video, Image-to-Video, khung hình đầu-cuối (Interpolation), nhiều ảnh tham chiếu (R2V), nối dài video (Extend) và nâng cấp 1080p/4K (**Veo 3.1**, **Omni 1.2 Flash**).
- 🔐 **Đăng nhập Google tự động lấy Cookie (Guided Login)**:
  - Mở cửa sổ Chrome tạm thời tách biệt hoàn toàn với hồ sơ cá nhân, bạn đăng nhập Google Flow bình thường rồi hệ thống tự trích xuất đầy đủ Cookie (kể cả `HttpOnly`) qua Chrome DevTools Protocol và nạp vào `flow2api` — không cần copy/paste DevTools hay cài extension.
  - Hỗ trợ cả nút **Đăng nhập Google** trực tiếp trên trang quản trị (khi chạy native) và script `scripts/guided_google_login.py` không cần cài thêm thư viện (khi chạy bằng Docker).
- 🇻🇳 **Đa ngôn ngữ mặc định Tiếng Việt (`vi`)**: Toàn bộ giao diện đăng nhập, bảng điều khiển quản trị, trang test model, thông báo API và trang cấu hình extension mặc định hiển thị Tiếng Việt (vẫn có thể chuyển sang `English` hoặc `中文` ở góc trên bên phải).
- 🔄 **Tự động làm mới Cookie & theo dõi số dư**: Định kỳ kiểm tra phiên đăng nhập, hiển thị số dư **VideoFX Credits**.
- 🚀 **Cân bằng tải & Proxy**: Xoay vòng nhiều tài khoản, giới hạn luồng đồng thời, hỗ trợ HTTP/SOCKS5 Proxy.
- 🧩 **Tương thích cả OpenAI và Gemini API**:
  - OpenAI: `POST /v1/chat/completions` (`stream: true`)
  - Gemini: `POST /v1beta/models/{model}:generateContent`, `:streamGenerateContent`

---

## 🚀 Cài đặt và khởi chạy nhanh

### Yêu cầu
- **Docker & Docker Compose** (khuyên dùng) hoặc **Python 3.11 / 3.12**
- **Google Chrome** trên máy (nếu dùng tính năng Guided Google Login)

### Cách 1: Chạy trực tiếp trên máy bằng `./start_local.sh` (Khuyên dùng cho macOS/Desktop)

Chế độ này cho phép bấm nút **Đăng nhập Google** và mở thẳng Chrome ngay trong cổng quản trị web (`http://localhost:38000`) chỉ với 1 click:

```bash
git clone https://github.com/HadesDev99/flow2api.git
cd flow2api
./start_local.sh
```

*(Script tự tạo `.venv` Python 3.11, cài thư viện, tạo `config/setting.toml` và chạy server tại `http://localhost:38000`.)*

### Cách 2: Chạy bằng Docker

```bash
git clone https://github.com/HadesDev99/flow2api.git
cd flow2api
mkdir -p data tmp
cp config/setting_example.toml config/setting.toml

# Build và chạy từ mã nguồn bản fork (cổng mặc định 38000 -> 8000)
docker compose -f docker-compose.local.yml up -d --build
```

Xem log:
```bash
docker compose -f docker-compose.local.yml logs -f
```

### Truy cập lần đầu
- **Trang quản trị:** `http://localhost:38000`
  - Tài khoản mặc định: `admin` / `admin` (hãy đổi mật khẩu ngay sau khi đăng nhập)
- **Trang thử nghiệm model:** `http://localhost:38000/test`
- **Kiểm tra trạng thái:** `http://localhost:38000/health`
- **API Key mặc định:** `han1234` (trong `config/setting.toml`)

---

## 🔐 Thêm tài khoản bằng Guided Google Login

### Khi chạy trực tiếp bằng `./start_local.sh` (hoặc Python Native)
Trong trang quản trị `http://localhost:38000` → bấm nút **Đăng nhập Google** → **Tạo link đăng nhập Google**.
Hệ thống sẽ tạo ra một đường link riêng (`/guided-login/<session_id>?token=...`) để bạn mở trên **bất kỳ trình duyệt nào bạn muốn** (Safari, Arc, Firefox, Chrome...) và đăng nhập trực tiếp qua giao diện stream; hoặc bạn có thể bỏ tick chế độ chạy ẩn để mở trực tiếp cửa sổ Chrome trên máy.

### Khi chạy trong Docker
Do container Docker không tự bật cửa sổ Chrome lên màn hình máy tính được, bạn chỉ cần chạy 1 lệnh trên Terminal máy host (không cần cài thêm thư viện nào, chỉ dùng Python stdlib có sẵn):

```bash
python3 scripts/guided_google_login.py
```

Các tùy chọn thêm nếu cần:
```bash
python3 scripts/guided_google_login.py \
  --base-url http://localhost:38000 \
  --username admin \
  --password <mật_khẩu_admin_nếu_đã_đổi> \
  --remark "tài khoản test"
```

Luồng hoạt động:
1. Script đăng nhập vào API quản trị của `flow2api` để lấy quyền thêm tài khoản.
2. Mở một cửa sổ **Google Chrome tạm thời** (profile cô lập hoàn toàn, không đụng vào Chrome cá nhân) tại `https://flow.google.com/projects`.
3. Bạn tự đăng nhập tài khoản Google như bình thường.
4. Ngay khi vào trang Flow và đủ Cookie phiên (`OSID` / `__Secure-OSID` + `SID`...), script tự lấy trọn bộ Cookie JSON qua CDP, đẩy vào `flow2api` (tự động cập nhật nếu tài khoản đã tồn tại), rồi đóng Chrome và xóa sạch thư mục profile tạm.

### Khi chạy Native (Python trực tiếp trên máy)
Trong trang quản trị `http://localhost:38000` → bấm nút **Đăng nhập Google** → bấm **Mở Chrome đăng nhập Google** để thực hiện trực tiếp ngay trên giao diện web.

---

## 📋 Danh sách Model hỗ trợ

### Tạo ảnh (Nano Banana 2.1 & Nano Banana 2 Lite)
- `gemini-3.1-flash-image-{landscape,portrait,square,four-three,three-four}` (hỗ trợ thêm hậu tố `-2k`, `-4k`)
- `gemini-3.1-flash-lite-image-{landscape,portrait,square,four-three,three-four}` (hỗ trợ thêm hậu tố `-2k`, `-4k`)
- Tên ngắn: `gemini-3.1-flash-image`, `gemini-3.1-flash-lite-image` (kèm `aspectRatio` / `imageSize` ở endpoint Gemini)

### Tạo video (Veo 3.1 & Omni 1.2 Flash)
| Tên model | Dòng upstream | Khả năng |
|---|---|---|
| `veo-3.1-lite` / `veo-3.1-fast` / `veo-3.1-quality` / `omni-1.2-flash` | Mặc định | Video ngang 8 giây |
| `veo-3.1-{lite,fast,quality}-{4,6,8}s-{landscape,portrait}` | Veo 3.1 | Văn bản -> Video (T2V) |
| `omni-1.2-flash-{3..15}s-{landscape,portrait}` | Omni 1.2 Flash | T2V & 1–3 ảnh tham chiếu (`3–10s` miễn phí, `11–15s` cần gói Plus/Pro/Ultra) |
| `veo-3.1-{lite,fast,quality}-i2v-{4,6}s-{landscape,portrait}` | Veo 3.1 | 1 ảnh đầu hoặc 2 ảnh đầu/cuối (I2V) |
| `veo-3.1-{lite,fast}-r2v-8s-{landscape,portrait}` | Veo 3.1 | Nhiều ảnh tham chiếu (tối đa 3 ảnh) |
| `veo-3.1-{lite,fast,quality}-extend-8s-{landscape,portrait}` | Veo 3.1 | Nối dài video (`extend://VIDEO_MEDIA_ID`) |

---

## 📡 Ví dụ gọi API

### Tạo video từ văn bản (OpenAI-compatible, bắt buộc `stream: true`)
```bash
curl -X POST "http://localhost:38000/v1/chat/completions" \
  -H "Authorization: Bearer han1234" \
  -H "Content-Type: application/json" \
  -d '{
    "model": "veo-3.1-fast-8s-landscape",
    "messages": [
      {
        "role": "user",
        "content": "Một chú mèo cam đang chạy đuổi bướm trên thảm cỏ dưới nắng chiều"
      }
    ],
    "stream": true
  }'
```

### Tạo ảnh chuẩn Gemini API
```bash
curl -X POST "http://localhost:38000/models/gemini-3.1-flash-image:generateContent" \
  -H "x-goog-api-key: han1234" \
  -H "Content-Type: application/json" \
  -d '{
    "contents": [
      {
        "role": "user",
        "parts": [{ "text": "Một quả táo đỏ đặt trên bàn gỗ tối giản, ánh sáng studio" }]
      }
    ],
    "generationConfig": {
      "responseModalities": ["IMAGE"],
      "imageConfig": { "aspectRatio": "1:1", "imageSize": "1K" }
    }
  }'
```

---

## 📄 Giấy phép
Dự án sử dụng giấy phép [MIT](LICENSE).
