import dotenv from "dotenv";
import { connectToDB } from "./config/db";
import http from "http";
import app from "./app";

dotenv.config();

async function startserver() {
  await connectToDB();
  const server = http.createServer(app);
  server.listen(process.env.PORT, () => {
    console.log(`server is now listenning to port ${process.env.PORT}`);
  });
}

startserver().catch((err) => {
  console.error("error while starting the server", err);
  process.exit(1);
});
