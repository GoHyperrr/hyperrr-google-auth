# Hyperrr Google OAuth & OpenID Connect Extension

Official Google Authentication Provider extension for Hyperrr Commerce applications.

---

## 📦 Dual Package Distribution

- **Backend Python Package**: Published on PyPI as `hyperrr-google-auth`
- **Frontend TypeScript Plugin**: Published on npm as `@hyperrr-extension/google-auth`

---

## 🚀 Installation & Setup

### 1. Server Installation
```bash
hyperrr add google_auth
# or
pip install hyperrr-google-auth
```

### 2. Storefront / Admin SDK Installation
```bash
npm install @hyperrr/sdk @hyperrr-extension/google-auth
```

---

## 💻 TypeScript Usage

```typescript
import { HyperrrClient } from "@hyperrr/sdk";
import { googleAuthPlugin } from "@hyperrr-extension/google-auth";

const client = new HyperrrClient({
  baseUrl: "https://api.yourstore.com",
}).use(googleAuthPlugin());

// 1. Manage Settings (Typed)
await client.googleAuth.updateSettings({
  client_id: "google_app_id.apps.googleusercontent.com",
  redirect_uri: "https://mystore.com/auth/callback",
});

// 2. Generate Google Login URL
const { authUrl } = await client.googleAuth.getLoginUrl();

// 3. Verify ID Token from Google Callback
const { token, customer } = await client.googleAuth.verifyIdToken(idToken);
```
