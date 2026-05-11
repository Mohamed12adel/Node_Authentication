import jwt from "jsonwebtoken";
export async function createAccessToken(
  userId: string,
  role: "user" | "admin",
  tokenversion: number,
) {
  const payload = { sub: userId, role, tokenversion };
  return jwt.sign(payload, process.env.JWT_ACCESS_SECRET!, {
    expiresIn: "30m",
  });
}

export async function createRefreshToken(userId: string, tokenversion: number) {
  const payload = { sub: userId, tokenversion };
  return jwt.sign(payload, process.env.JWT_ACCESS_SECRET!, {
    expiresIn: "7d",
  });
}

export async function verifyAccessToken(token: string) {
  return jwt.verify(token, process.env.JWT_ACCESS_SECRET!) as {
    sub: string;
    role: "user" | "admin";
    tokenversion: number;
  };
}

export async function verifyRefreshToken(token: string) {
  return jwt.verify(token, process.env.JWT_ACCESS_SECRET!) as {
    sub: string;
    tokenversion: number;
  };
}
