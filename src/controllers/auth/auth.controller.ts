import { Request, Response } from "express";
import { loginSchema, registerSchema } from "./auth.schema";
import { User } from "../../models/user.model";
import { checkPassword, hashPassword } from "../../lib/hash";
import jwt from "jsonwebtoken";
import { sendEmail } from "../../lib/email";
import {
  createAccessToken,
  createRefreshToken,
  verifyRefreshToken,
} from "../../lib/token";
import crypto from "crypto";
import { OAuth2Client } from "google-auth-library";
import { authenticator } from "@otplib/preset-default";

function getAppUrl() {
  return process.env.APP_URL || `http://localhost:${process.env.PORT}`;
}

function getGoogleClient() {
  const clientId = process.env.GOOGLE_CLIENT_ID;
  const clientSecret = process.env.GOOGLE_CLIENT_SECRET;
  const redirectUri = process.env.GOOGLE_REDIRECT_URI;

  if (!clientId || !clientSecret) {
    throw new Error("Google client id and secret both are missing");
  }
  return new OAuth2Client({
    clientId,
    clientSecret,
    redirectUri,
  });
}
// create new user
export async function registerHandler(req: Request, res: Response) {
  try {
    const result = registerSchema.safeParse(req.body);
    if (!result.success) {
      return res.status(400).json({
        message: "invalid data!",
        errors: result.error.flatten(),
      });
    }

    const { name, email, password } = result.data;

    // check if email is existing
    const normalizedemail = email.toLowerCase().trim();
    const existingemail = await User.findOne({ email: normalizedemail });
    if (existingemail) {
      return res.status(409).json({
        message: "Email is existing please try again with another email",
      });
    }

    const hashedpassword = await hashPassword(password);

    const newlycreateduser = await User.create({
      name: name,
      role: "user",
      passwordHash: hashedpassword,
      email: normalizedemail,
      isEmailVerified: false,
      twoFactorEnabled: false,
    });

    const verifyToken = jwt.sign(
      { sub: newlycreateduser.id },
      process.env.JWT_ACCESS_SECRET!,
      { expiresIn: "1d" },
    );
    const verifyUrl = `${getAppUrl()}/Auth/verify-email?token=${verifyToken}`;
    await sendEmail(
      newlycreateduser.email,
      "verify your email",
      `
        <p>please verify your email by clicking this link:</p>
        <p><a href="${verifyUrl}">${verifyUrl}</a></p>
        `,
    );

    res.status(201).json({
      message: "User Registered",
      user: {
        id: newlycreateduser.id,
        email: newlycreateduser.email,
        role: newlycreateduser.role,
        isverified: newlycreateduser.isEmailVerified,
      },
    });
  } catch (err) {
    console.log(err);
    return res.status(500).json({
      message: "internal server error",
    });
  }
}

export async function verifyRegisterHandler(req: Request, res: Response) {
  const token = req.query.token as string | undefined;
  if (!token) {
    return res.status(400).json({
      message: "verification token is missing",
    });
  }
  try {
    const payload = jwt.verify(token, process.env.JWT_ACCESS_SECRET!) as {
      sub: string;
    };

    const user = await User.findById(payload.sub);
    if (!user) {
      return res.status(400).json({
        message: "user not found",
      });
    }

    if (user.isEmailVerified) {
      return res.json({
        message: "Email is already verified",
      });
    }
    user.isEmailVerified = true;
    await user.save();
    return res.json({
      message: "Email is now verified you can now login!",
    });
  } catch (err) {
    console.log(err);
    return res.status(500).json({
      messsage: "internal server error",
    });
  }
}

export async function loginHandler(req: Request, res: Response) {
  try {
    const result = loginSchema.safeParse(req.body);
    if (!result.success) {
      return res.status(400).json({
        message: "invalid data!",
        errors: result.error.flatten(),
      });
    }

    const { email, password, twoFactorCode } = result.data;
    // check if email is existing
    const normalizedemail = email.toLowerCase().trim();
    const user = await User.findOne({ email: normalizedemail });
    if (!user) {
      return res.status(400).json({
        message: "Invalid email or password",
      });
    }
    const ok = await checkPassword(password, user.passwordHash);
    if (!ok) {
      return res.status(400).json({
        message: "Invalid password",
      });
    }

    if (!user.isEmailVerified) {
      return res.status(409).json({
        message: "please verify your email before logging...",
      });
    }

    if (user.twoFactorEnabled) {
      if (!twoFactorCode || typeof twoFactorCode !== "string") {
        return res.status(400).json({
          message: "two factor code is required",
        });
      }
      if (!user.twoFactorSecret) {
        return res.status(400).json({
          message: "two factor misconfigured for this account",
        });
      }
      const isValidCode = authenticator.check(
        twoFactorCode,
        user.twoFactorSecret,
      );

      if (!isValidCode) {
        return res.status(400).json({
          message: "Invalid two factor code",
        });
      }
    }

    const accessToken = await createAccessToken(
      user.id,
      "user",
      user.tokenVersion,
    );
    const refreshToken = await createRefreshToken(user.id, user.tokenVersion);
    const isprod = process.env.NODE_ENV === "production";
    res.cookie("refreshToken", refreshToken, {
      httpOnly: true,
      secure: isprod,
      sameSite: "lax",
      maxAge: 7 * 24 * 60 * 60 * 1000,
    });

    return res.status(200).json({
      message: "Login successfuly",
      accessToken,
      user: {
        id: user.id,
        email: user.email,
        role: user.role,
        isVerified: user.isEmailVerified,
        twoFactorEnabled: user.twoFactorEnabled,
      },
    });
  } catch (err) {
    console.log(err);
    return res.status(500).json({
      messsage: "internal server error",
    });
  }
}

export async function refreshTokenHandler(req: Request, res: Response) {
  try {
    const token = req.cookies?.refreshToken as string | undefined;
    if (!token) {
      return res.status(400).json({
        message: "refresh token is missing",
      });
    }
    const payload = await verifyRefreshToken(token);
    const user = await User.findById(payload.sub);
    if (!user) {
      return res.status(401).json({
        message: "User  not found",
      });
    }
    if (user.tokenVersion !== payload.tokenversion) {
      return res.status(401).json({
        message: "Refresh token invalid",
      });
    }

    const newAccessToken = await createAccessToken(
      user.id,
      user.role,
      user.tokenVersion,
    );
    const newRefreshToken = await createRefreshToken(
      user.id,
      user.tokenVersion,
    );
    const isprod = process.env.NODE_ENV === "production";
    res.cookie("refreshToken", newRefreshToken, {
      httpOnly: true,
      secure: isprod,
      sameSite: "lax",
      maxAge: 7 * 24 * 60 * 60 * 1000,
    });

    return res.status(200).json({
      message: "TokenRefreshed",
      accessToken: newAccessToken,
      user: {
        id: user.id,
        email: user.email,
        role: user.role,
        isVerified: user.isEmailVerified,
        twoFactorEnabled: user.twoFactorEnabled,
      },
    });
  } catch (err) {
    console.log(err);
    return res.status(500).json({
      messsage: "internal server error",
    });
  }
}

export async function logoutHandler(req: Request, res: Response) {
  res.clearCookie("refreshToken", { path: "/" });
  res.status(200).json({
    message: "logged out successfuly",
  });
}

export async function forgetPasswordHandler(req: Request, res: Response) {
  try {
    const { email } = req.body as { email?: string };
    if (!email) {
      return res.status(400).json({
        message: "invalid email!",
      });
    }
    const normalizedemail = email.toLowerCase().trim();
    const user = await User.findOne({ email: normalizedemail });
    if (!user) {
      return res.status(401).json({
        message: "User  not found",
      });
    }
    const rawtoken = crypto.randomBytes(32).toString("hex");
    const tokenHash = crypto
      .createHash("sha256")
      .update(rawtoken)
      .digest("hex");
    user.resetPasswordToken = tokenHash;
    user.resetPasswordExpires = new Date(Date.now() + 15 * 60 * 1000);
    await user.save();
    const resetUrl = `${getAppUrl()}/auth/reset-password?token=${rawtoken}`;
    await sendEmail(
      user.email,
      "Reset your password",
      `
      <p>You requested password reset. click on the below link to reset the password:</p>
        <p><a href="${resetUrl}">${resetUrl}</a></p>
      `,
    );
    return res.json({
      message:
        "if an account with this email exists, we will send you a reset link",
    });
  } catch (err) {
    console.log(err);
    return res.status(500).json({
      messsage: "internal server error",
    });
  }
}

export async function resetPasswordHandler(req: Request, res: Response) {
  const { token, password } = req.body as { token?: string; password?: string };
  if (!token) {
    return res.status(400).json({
      message: "Reset token is missing",
    });
  }

  if (!password || password.length < 6) {
    return res.status(400).json({
      message: "Password should be at least 6 char long",
    });
  }
  try {
    const tokenHash = crypto.createHash("sha256").update(token).digest("hex");
    const user = await User.findOne({
      resetPasswordToken: tokenHash,
      resetPasswordExpires: { $gt: new Date(Date.now()) },
    });
    if (!user) {
      return res.status(400).json({
        message: "No user found",
      });
    }

    const newpasswordHash = await hashPassword(password);
    user.passwordHash = newpasswordHash;

    user.resetPasswordToken = undefined;
    user.resetPasswordExpires = undefined;
    user.tokenVersion = user.tokenVersion + 1; // delete all refresh tokens
    await user.save();
    return res.status(200).json({
      message: "password reset successfully",
    });
  } catch (err) {
    console.log(err);
    return res.status(500).json({
      messsage: "internal server error",
    });
  }
}

export async function googleAuthStartHandler(req: Request, res: Response) {
  try {
    const client = getGoogleClient();
    const url = client.generateAuthUrl({
      access_type: "offline",
      prompt: "consent",
      scope: ["openid", "email", "profile"],
    });

    return res.redirect(url);
  } catch (err) {
    console.log(err);
    return res.status(500).json({
      messsage: "internal server error",
    });
  }
}

export async function googleAuthCallbackHandler(req: Request, res: Response) {
  const code = req.query.code as string | undefined;

  if (!code) {
    return res.status(400).json({
      message: "Invalid code in callback",
    });
  }
  try {
    const client = getGoogleClient();
    const { tokens } = await client.getToken(code);
    if (!tokens.id_token) {
      return res.status(400).json({
        message: "no google id_token",
      });
    }
    const ticket = await client.verifyIdToken({
      idToken: tokens.id_token,
      audience: process.env.GOOGLE_CLIENT_ID,
    });

    const payload = ticket.getPayload();
    const email = payload?.email;
    const emailVerified = payload?.email_verified;
    if (!email || !emailVerified) {
      return res.status(400).json({
        message: "missing email or email is not verified",
      });
    }

    const normalizedEmail = email.toLowerCase().trim();

    let user = await User.findOne({ email: normalizedEmail });

    if (!user) {
      const randomPassword = crypto.randomBytes(16).toString("hex");
      const passwordHash = await hashPassword(randomPassword);

      user = await User.create({
        email: normalizedEmail,
        passwordHash,
        role: "user",
        isEmailVerified: true,
        twoFactorEnabled: false,
      });
    } else {
      if (!user.isEmailVerified) {
        user.isEmailVerified = true;
        await user.save();
      }
    }

    const accessToken = createAccessToken(
      user.id,
      user.role as "user" | "admin",
      user.tokenVersion,
    );

    const refreshToken = createRefreshToken(user.id, user.tokenVersion);

    const isProd = process.env.NODE_ENV === "production";

    res.cookie("refreshToken", refreshToken, {
      httpOnly: true,
      secure: isProd,
      sameSite: "lax",
      maxAge: 7 * 24 * 60 * 60 * 1000,
    });

    return res.json({
      message: "Google login successfully",
      accessToken,
      user: {
        id: user.id,
        email: user.email,
        role: user.role,
        isEmailVerified: user.isEmailVerified,
      },
    });
  } catch (err) {
    console.log(err);
    return res.status(500).json({
      messsage: "internal server error",
    });
  }
}

export async function twoFASetupHandler(req: Request, res: Response) {
  const authReq = req as any;
  const authUser = authReq.user;
  if (!authUser) {
    return res.status(401).json({
      message: "Not authenticated",
    });
  }
  try {
    const user = await User.findById(authUser.id);
    if (!user) {
      return res.status(404).json({
        message: "user not found",
      });
    }
    const secret = authenticator.generateSecret();
    const issuer = "NodeAdvancedAuthApp";
    const otpAuthUrl = authenticator.keyuri(user.email, issuer, secret);

    user.twoFactorSecret = secret;
    user.twoFactorEnabled = false;

    await user.save();
    return res.json({
      message: "2FA Setup is done",
      otpAuthUrl,
      secret,
    });
  } catch (err) {
    console.log(err);
    return res.status(500).json({
      messsage: "internal server error",
    });
  }
}

export async function twoFAVerifyHandler(req: Request, res: Response) {
  const authReq = req as any;
  const authUser = authReq.user;

  if (!authUser) {
    return res.status(401).json({
      message: "Not authenticated",
    });
  }

  const { code } = req.body as { code?: string };

  if (!code) {
    return res.status(400).json({
      message: "Two factor code is required",
    });
  }

  try {
    const user = await User.findById(authUser.id);
    if (!user) {
      return res.status(404).json({
        message: "User not found",
      });
    }

    if (!user.twoFactorSecret) {
      return res.status(400).json({
        message: "You dont have 2fa setup yet.",
      });
    }

    const isValid = authenticator.check(code, user.twoFactorSecret);

    if (!isValid) {
      return res.status(400).json({
        message: "Invalid two factor code",
      });
    }

    user.twoFactorEnabled = true;
    await user.save();

    return res.json({
      message: "2FA enabled successfully",
      twoFactorEnabled: true,
    });
  } catch (err) {
    console.log(err);
    return res.status(500).json({
      message: "Internal server error",
    });
  }
}
