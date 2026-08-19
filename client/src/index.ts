import { definePlugin } from "@hyperrr/sdk";

export interface GoogleAuthSettings {
  client_id: string;
  client_secret: string;
  redirect_uri: string;
}

export interface GoogleAuthExtensionApi {
  // Settings & Configuration
  getSettings: () => Promise<GoogleAuthSettings>;
  updateSettings: (settings: Partial<GoogleAuthSettings>) => Promise<{ status: string; settings: GoogleAuthSettings }>;
  getSettingsSchema: () => Promise<{ schema: Record<string, any> }>;

  // Custom Auth Operations
  getLoginUrl: (redirectUri?: string) => Promise<{ authUrl: string }>;
  verifyIdToken: (idToken: string) => Promise<{ token: string; customer: any }>;
}

/**
 * Hyperrr Google Auth Client Plugin
 *
 * @example
 * ```typescript
 * import { HyperrrClient } from "@hyperrr/sdk";
 * import { googleAuthPlugin } from "@hyperrr-extension/google-auth";
 *
 * const client = new HyperrrClient({ ... }).use(googleAuthPlugin());
 *
 * // Typed settings management:
 * await client.googleAuth.updateSettings({ client_id: "google_xyz.apps.googleusercontent.com" });
 * ```
 */
export const googleAuthPlugin = () =>
  definePlugin("googleAuth", (client): GoogleAuthExtensionApi => ({
    getSettings: async (): Promise<GoogleAuthSettings> => {
      const app = await client.extensions.get("google_auth");
      return (app as any).settings || {};
    },
    updateSettings: async (settings: Partial<GoogleAuthSettings>) => {
      return client.extensions.updateSettings("google_auth", settings);
    },
    getSettingsSchema: async () => {
      return client.extensions.getSchema("google_auth");
    },
    getLoginUrl: async (redirectUri?: string) => {
      return client.ext("google_auth").get("/login-url", { redirectUri });
    },
    verifyIdToken: async (idToken: string) => {
      return client.ext("google_auth").post("/verify-token", { idToken });
    },
  }));

export default googleAuthPlugin;
