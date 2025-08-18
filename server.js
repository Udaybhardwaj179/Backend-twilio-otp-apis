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

// ---------- constants & helpers ----------
const PURPOSE = {
  VERIFY: "ACCOUNT_VERIFY",
  RESET: "PASSWORD_RESET",
};

const RegisterSchema = z.object({
  name: z.string().min(1),
  className: z.string().min(1),
  rollNo: z.string().min(1),
  phone: z.string().optional(),           // E.164 preferred (+91..., +1...)
  email: z.string().email().optional(),
  details: z.any().optional(),            // JSON like { bca: { year: 2002 } }
  password: z.string().min(6).optional(), // optional at register
});

function generateOtp(length = 6) {
  // Secure numeric OTP with constant length
  return String(crypto.randomInt(0, 10 ** length)).padStart(length, "0");
}

async function createOtpToken(prisma, userId, purpose, ttlMinutes = 10) {
  const expiresAt = new Date(Date.now() + ttlMinutes * 60 * 1000);
  const code = generateOtp(6);
  const token = await prisma.otpToken.create({
    data: { userId, purpose, code, expiresAt },
  });
  return token;
}

async function validateAndConsumeOtp(prisma, userId, purpose, code) {
  const token = await prisma.otpToken.findFirst({
    where: {
      userId,
      purpose,
      code,
      consumedAt: null,
      expiresAt: { gt: new Date() },
    },
    orderBy: { createdAt: "desc" },
  });
  if (!token) return false;

  await prisma.otpToken.update({
    where: { id: token.id },
    data: { consumedAt: new Date() },
  });
  return true;
}

// ---------- routes ----------

// REGISTER (create user; create VERIFY OTP; SMS)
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
      },
      select: {
        id: true, name: true, className: true, rollNo: true,
        isVerified: true, isDeleted: true, createdAt: true,
        details: true, phone: true, email: true
      }
    });

    // create VERIFY token and send
    const token = await createOtpToken(prisma, user.id, PURPOSE.VERIFY, 10);
    if (phone) {
      await sms.messages.create({
        to: phone,
        from: process.env.TWILIO_FROM,
        body: `Your verification code is ${token.code}. It expires in 10 minutes.`,
      });
    }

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

// VERIFY (ACCOUNT_VERIFY OTP -> mark isVerified)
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
    if (user.isVerified) return res.json({ message: "Otp Expired" });

    const ok = await validateAndConsumeOtp(prisma, user.id, PURPOSE.VERIFY, otp);
    if (!ok) return res.status(400).json({ error: "Invalid or expired OTP" });

    await prisma.register.update({
      where: { id: user.id },
      data: { isVerified: true },
    });
    // await prisma.otpToken.update({
    //   where: { id: user.id },
    //   data: { code: null },
    // });

    return res.json({ message: "Verified successfully" });
  } catch (e) {
    console.error(e);
    return res.status(500).json({ error: "Internal server error" });
  }
});

// LOGIN (by rollNo + className OR by email; requires password & verified)
app.post("/login", async (req, res) => {
  const LoginSchema = z.object({
    rollNo: z.string().optional(),
    className: z.string().optional(),
    email: z.string().email().optional(),
    password: z.string().min(6),
  });
  try {
    const { rollNo, className, email, password } = LoginSchema.parse(req.body);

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

    return res.json({
      message: "Login successful",
      user: {
        id: user.id,
        name: user.name,
        className: user.className,
        rollNo: user.rollNo,
        email: user.email,
        phone: user.phone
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

// FORGOT PASSWORD (create RESET OTP; SMS)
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

    const token = await createOtpToken(prisma, user.id, PURPOSE.RESET, 10);

    await sms.messages.create({
      to: user.phone,
      from: process.env.TWILIO_FROM,
      body: `Your password reset code is ${token.code}. It expires in 10 minutes.`,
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

// RESET PASSWORD (validate RESET OTP; set new password)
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

    const ok = await validateAndConsumeOtp(prisma, user.id, PURPOSE.RESET, otp);
    if (!ok) return res.status(400).json({ error: "Invalid or expired reset OTP" });

    const passwordHash = await bcrypt.hash(newPassword, 10);
    await prisma.register.update({
      where: { id: user.id },
      data: { passwordHash },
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

// Get the users the data -GET Routes
// GET /classes
app.get("/classes", async (req, res) => {
  try {
    const { includeUnverified, includeDeleted, class: classFilter } = req.query;

    const where = {
      ...(includeDeleted === "true" ? {} : { isDeleted: false }),
      ...(includeUnverified === "true" ? {} : { isVerified: true }),
      ...(classFilter
        ? { className: { in: String(classFilter).split(",").map(s => s.trim()) } }
        : {}),
    };

    const rows = await prisma.register.findMany({
      where,
      orderBy: [{ className: "asc" }, { rollNo: "asc" }],
      select: {
        id: true,
        name: true,
        className: true,
        rollNo: true,
        isVerified: true,
        isDeleted: true,
        createdAt: true,
        details: true,
        phone: true,
        email: true,
      },
    });

    // group + count
    const grouped = rows.reduce((acc, r) => {
      const key = r.className;
      if (!acc[key]) acc[key] = { count: 0, records: [] };
      acc[key].count += 1;
      acc[key].records.push(r);
      return acc;
    }, {});
    if (rows.length===0){
      return res.json({ message: "Record Is Empty" })
    }
    return res.json(grouped);
  } catch (err) {
    console.error(err);
    return res.status(500).json({ error: "Internal server error" });
  }
});



const PORT = process.env.PORT || 5000;
app.listen(PORT, () => console.log(`Server running on :${PORT}`));
