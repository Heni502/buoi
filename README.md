# Axiom Key Server & iOS Gate Bundle

## 1. Chạy Server Key
```bash
pip install fastapi uvicorn pydantic
export KEY_SERVER_ADMIN_TOKEN="change-me-admin-secret"
export KEY_SERVER_SIGNING_SECRET="change-me-hmac-secret"
uvicorn server.key_server:app --host 0.0.0.0 --port 8000
```

## 2. Gắn vào dự án iOS / IPA
- Thêm `ios/LicenseGate.h` và `ios/LicenseGate.m` vào target ứng dụng iOS.
- Gọi `[LicenseGate hasActiveCachedKey]` hoặc `[LicenseGate presentGateOnWindow:withServerBaseURL:completion:]` trước khi mở màn hình chính.
- Sau khi build `.app`, đóng gói thư mục `Payload/` thành `.ipa` và ký bằng chứng chỉ của bạn.
