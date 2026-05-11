import { NextFunction, Request, Response } from "express";
import { verifyAccessToken } from "../lib/token";
import { User } from "../models/user.model";

async function requireAuth(req: Request, res: Response, next: NextFunction) {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    return res.status(401).json({
      message: "you are not auth user! you cant enter the building",
    });
  }
  const token = authHeader.split(" ")[1];
  try {
    const payload = await verifyAccessToken(token);
    const user = await User.findById(payload.sub);
    if (!user) {
      return res.status(401).json({
        message: "user not found",
      });
    }
    if (user?.tokenVersion !== payload.tokenversion) {
      return res.status(401).json({
        message: "Token invalid",
      });
    }

    const authReq = req as any;
    authReq.user = {
      id: user?.id,
      email: user?.email,
      name: user?.email,
      role: user?.role,
      isEmailVerified: user?.isEmailVerified,
    };
    next();
  } catch (err) {
    return res.status(401).json({
      message: "Invalid Token",
    });
  }
}

export default requireAuth;
