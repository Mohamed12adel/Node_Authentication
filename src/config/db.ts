import mongoose from "mongoose";
import process from "node:process";

export async function connectToDB() {
  try {
    await mongoose.connect(process.env.MONGO_URI!);
    console.log("mongo connection is succesfuly established");
  } catch (err) {
    console.error("mongoDB connection error!");
    process.exit(1);
  }
}
