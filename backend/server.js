import express from "express";
import cors from "cors";
import bcrypt from "bcrypt";
import { openDb } from "./db.js";

const app = express();
app.use(cors());
app.use(express.json());

const OTPs = {};

// Create users table
(async () => {
  const db = await openDb();
  await db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      fullName TEXT,
      username TEXT UNIQUE,
      email TEXT UNIQUE,
      password TEXT,
      phone TEXT,
      address TEXT,
      lastLogin TEXT,
      failedAttempts INTEGER DEFAULT 0
    )
  `);
})();

// Registration endpoint
app.post("/api/register", async (req, res) => {
  const { fullName, username, email, password, phone, address } = req.body;
  const db = await openDb();

  const usernameRegex = /^[A-Z][A-Za-z0-9]*$/;
  const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  const passwordRegex = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@#$%]).{8,}$/;
  const phoneRegex = /^[0-9]{10}$/;

  if (
    !fullName || !usernameRegex.test(username) ||
    !emailRegex.test(email) || !passwordRegex.test(password) ||
    !phoneRegex.test(phone) || !address
  ) {
    return res.status(400).json({ error: "Invalid input" });
  }

  try {
    const hashedPassword = await bcrypt.hash(password, 10);
    await db.run(
      "INSERT INTO users (fullName, username, email, password, phone, address) VALUES (?,?,?,?,?,?)",
      [fullName, username, email, hashedPassword, phone, address]
    );
    res.json({ message: "User registered successfully" });
  } catch {
    res.status(400).json({ error: "User already exists" });
  }
});

// Login endpoint
app.post("/api/login", async (req, res) => {
  const { identifier, password } = req.body;
  const db = await openDb();

  const user = await db.get(
    "SELECT * FROM users WHERE username=? OR email=?",
    [identifier, identifier]
  );

  if (!user) return res.status(401).json({ error: "Invalid credentials" });
  if (user.failedAttempts >= 5) return res.status(403).json({ error: "Account locked" });

  const match = await bcrypt.compare(password, user.password);
  if (match) {
    await db.run("UPDATE users SET lastLogin=?, failedAttempts=0 WHERE id=?", [new Date().toISOString(), user.id]);
    res.json({ message: "Login successful", lastLogin: user.lastLogin });
  } else {
    await db.run("UPDATE users SET failedAttempts=failedAttempts+1 WHERE id=?", [user.id]);
    res.status(401).json({ error: "Invalid credentials" });
  }
});

// Forgot password endpoint
app.post("/api/forgot-password", async (req, res) => {
  const { email } = req.body;
  const db = await openDb();
  const user = await db.get("SELECT * FROM users WHERE email=?", [email]);

  if (!user) return res.status(400).json({ error: "Email not registered" });

  const otp = Math.floor(100000 + Math.random() * 900000).toString();
  OTPs[email] = otp;
  console.log(`OTP for ${email}: ${otp}`);

  res.json({ message: "OTP sent (check console)" });
});

// Reset password endpoint
app.post("/api/reset-password", async (req, res) => {
  const { email, otp, newPassword } = req.body;
  if (OTPs[email] !== otp) return res.status(400).json({ error: "Invalid OTP" });

  const db = await openDb();
  const hashedPassword = await bcrypt.hash(newPassword, 10);
  await db.run("UPDATE users SET password=?, failedAttempts=0 WHERE email=?", [hashedPassword, email]);
  delete OTPs[email];

  res.json({ message: "Password reset successfully" });
});

app.listen(5000, () => console.log("Backend running on http://localhost:5000"));
