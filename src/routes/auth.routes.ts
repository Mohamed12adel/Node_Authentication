import { Router } from "express";
import {
  forgetPasswordHandler,
  googleAuthCallbackHandler,
  googleAuthStartHandler,
  loginHandler,
  logoutHandler,
  refreshTokenHandler,
  registerHandler,
  resetPasswordHandler,
  twoFASetupHandler,
  twoFAVerifyHandler,
  verifyRegisterHandler,
} from "../controllers/auth/auth.controller";
import requireAuth from "../middleware/requireAuth";

const router = Router();

router.post("/register", registerHandler);
router.post("/login", loginHandler);
router.get("/verify-email", verifyRegisterHandler);
router.post("/refresh", refreshTokenHandler);
router.post("/logout", logoutHandler);
router.post("/forgot-password", forgetPasswordHandler);
router.post("/reset-password", resetPasswordHandler);
router.get("/google", googleAuthStartHandler);
router.get("/google/callback", googleAuthCallbackHandler);
router.post("/2fa/setup", requireAuth, twoFASetupHandler);
router.post("/2fa/verify", requireAuth, twoFAVerifyHandler);

export default router;
