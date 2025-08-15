require("dotenv").config();
const express = require("express");
const { PrismaClient } = require("@prisma/client");
const { z } = require("zod");
const twilio = require("twilio");
const crypto = require("crypto");
const bcrypt = require("bcryptjs");

const prisma = new PrismaClient();
const app = express();
app.use(express.json());

const sms = twilio(process.env.TWILIO_ACCOUNT_SID, process.env.TWILIO_AUTH_TOKEN);

// ---------- helpers ----------
const RegisterSchema = z.object({
  name: z.string().min(1),
  className: z.string().min(1),
  rollNo: z.string().min(1),
  phone: z.string().optional(),
  email: z.string().email().optional(),
  details: z.any().optional(),
  password: z.string().min(6).optional(), // NEW (optional at register)
});

function generateOtp(length = 6) {
  const n = 10 ** length;
  return String(crypto.randomInt(0, n)).padStart(length, "0");
}

// ---------- routes ----------

// REGISTER (send OTP; create user; optional password)
app.post("/register", async (req, res) => {
  try {
    const parsed = RegisterSchema.parse(req.body);
    const { name, className, rollNo, phone, email, details, password } = parsed;

    const existing = await prisma.register.findUnique({
      where: { rollNo_className: { rollNo, className } },
    });
    if (existing) {
      return res.status(409).json({ error: "Student already exists for this class." });
    }

    const otp = generateOtp(6);
    const otpExpiresAt = new Date(Date.now() + 10 * 60 * 1000);

    if (phone) {
      await sms.messages.create({
        to: phone,
        from: process.env.TWILIO_FROM,
        body: `Your verification code is ${otp}. It expires in 10 minutes.`,
      });
    }

    const passwordHash = password ? await bcrypt.hash(password, 10) : null;

    const user = await prisma.register.create({
      data: {
        name,
        className,
        rollNo,
        isVerified: false,
        isDeleted: false,
        details: details ?? undefined,
        phone,
        email,
        passwordHash,
        otp,
        otpExpiresAt,
      },
      select: {
        id: true, name: true, className: true, rollNo: true,
        isVerified: true, isDeleted: true, createdAt: true, verifiedAt: true,
        details: true, phone: true, email: true
      }
    });

    return res.status(201).json({
      message: phone
        ? "OTP sent and user created. Verify to complete registration."
        : "User created. No phone provided, OTP not sent.",
      user
    });
  } catch (err) {
    if (err.name === "ZodError") {
      return res.status(400).json({ error: "Invalid input", details: err.errors });
    }
    if (err.code === "P2002") {
      return res.status(409).json({ error: "Duplicate (rollNo, className)." });
    }
    console.error(err);
    return res.status(500).json({ error: "Internal server error" });
  }
});

// VERIFY (OTP for account verification)
app.post("/verify", async (req, res) => {
  const { rollNo, className, otp } = req.body || {};
  if (!rollNo || !className || !otp) {
    return res.status(400).json({ error: "rollNo, className, and otp are required" });
  }
  try {
    const user = await prisma.register.findUnique({
      where: { rollNo_className: { rollNo, className } },
    });
    if (!user) return res.status(404).json({ error: "User not found" });
    if (user.isVerified) return res.json({ message: "Already verified" });

    const expired = !user.otpExpiresAt || user.otpExpiresAt < new Date();
    if (!user.otp || user.otp !== otp || expired) {
      return res.status(400).json({ error: "Invalid or expired OTP" });
    }

    await prisma.register.update({
      where: { rollNo_className: { rollNo, className } },
      data: {
        isVerified: true,
        verifiedAt: new Date(),
        otp: null,
        otpExpiresAt: null,
      },
    });

    return res.json({ message: "Verified successfully" });
  } catch (e) {
    console.error(e);
    return res.status(500).json({ error: "Internal server error" });
  }
});

// LOGIN (by rollNo + className or by email; requires password & verified)
app.post("/login", async (req, res) => {
  const LoginSchema = z.object({
    rollNo: z.string().optional(),
    className: z.string().optional(),
    email: z.string().email().optional(),
    password: z.string().min(6),
  });
  try {
    const { rollNo, className, email, password } = LoginSchema.parse(req.body);

    // locate user
    let user = null;
    if (email) {
      user = await prisma.register.findFirst({ where: { email } });
    } else if (rollNo && className) {
      user = await prisma.register.findUnique({
        where: { rollNo_className: { rollNo, className } },
      });
    } else {
      return res.status(400).json({ error: "Provide either (email) or (rollNo + className)" });
    }

    if (!user) return res.status(404).json({ error: "User not found" });
    if (!user.isVerified) return res.status(403).json({ error: "Account not verified" });
    if (!user.passwordHash) return res.status(400).json({ error: "Password not set for this account" });

    const ok = await bcrypt.compare(password, user.passwordHash);
    if (!ok) return res.status(401).json({ error: "Invalid credentials" });

    // Keep it simple: return success (add JWT later if needed)
    return res.json({
      message: "Login successful",
      user: {
        id: user.id,
        name: user.name,
        className: user.className,
        rollNo: user.rollNo,
        email: user.email,
        phone: user.phone,
        verifiedAt: user.verifiedAt
      }
    });
  } catch (err) {
    if (err.name === "ZodError") {
      return res.status(400).json({ error: "Invalid input", details: err.errors });
    }
    console.error(err);
    return res.status(500).json({ error: "Internal server error" });
  }
});

// FORGOT PASSWORD (send reset OTP via SMS to user's phone)
app.post("/forgot-password", async (req, res) => {
  const ForgotSchema = z.object({
    rollNo: z.string().optional(),
    className: z.string().optional(),
    email: z.string().email().optional(),
  });
  try {
    const { rollNo, className, email } = ForgotSchema.parse(req.body);

    let user = null;
    if (email) {
      user = await prisma.register.findFirst({ where: { email } });
    } else if (rollNo && className) {
      user = await prisma.register.findUnique({
        where: { rollNo_className: { rollNo, className } },
      });
    } else {
      return res.status(400).json({ error: "Provide either (email) or (rollNo + className)" });
    }

    if (!user) return res.status(404).json({ error: "User not found" });
    if (!user.phone) return res.status(400).json({ error: "No phone on file for SMS reset" });

    const resetOtp = generateOtp(6);
    const resetOtpExp = new Date(Date.now() + 10 * 60 * 1000);

    await prisma.register.update({
      where: { id: user.id },
      data: { resetOtp, resetOtpExp },
    });

    await sms.messages.create({
      to: user.phone,
      from: process.env.TWILIO_FROM,
      body: `Your password reset code is ${resetOtp}. It expires in 10 minutes.`,
    });

    return res.json({ message: "Reset OTP sent via SMS" });
  } catch (err) {
    if (err.name === "ZodError") {
      return res.status(400).json({ error: "Invalid input", details: err.errors });
    }
    console.error(err);
    return res.status(500).json({ error: "Internal server error" });
  }
});

// RESET PASSWORD (submit reset OTP + new password)
app.post("/reset-password", async (req, res) => {
  const ResetSchema = z.object({
    rollNo: z.string().optional(),
    className: z.string().optional(),
    email: z.string().email().optional(),
    otp: z.string().min(4),
    newPassword: z.string().min(6),
  });
  try {
    const { rollNo, className, email, otp, newPassword } = ResetSchema.parse(req.body);

    let user = null;
    if (email) {
      user = await prisma.register.findFirst({ where: { email } });
    } else if (rollNo && className) {
      user = await prisma.register.findUnique({
        where: { rollNo_className: { rollNo, className } },
      });
    } else {
      return res.status(400).json({ error: "Provide either (email) or (rollNo + className)" });
    }

    if (!user) return res.status(404).json({ error: "User not found" });
    const expired = !user.resetOtpExp || user.resetOtpExp < new Date();
    if (!user.resetOtp || user.resetOtp !== otp || expired) {
      return res.status(400).json({ error: "Invalid or expired reset OTP" });
    }

    const passwordHash = await bcrypt.hash(newPassword, 10);
    await prisma.register.update({
      where: { id: user.id },
      data: { passwordHash, resetOtp: null, resetOtpExp: null },
    });

    return res.json({ message: "Password reset successful" });
  } catch (err) {
    if (err.name === "ZodError") {
      return res.status(400).json({ error: "Invalid input", details: err.errors });
    }
    console.error(err);
    return res.status(500).json({ error: "Internal server error" });
  }
});

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => console.log(`Server running on :${PORT}`));
