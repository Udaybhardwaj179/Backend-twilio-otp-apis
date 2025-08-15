-- CreateTable
CREATE TABLE "public"."register" (
    "id" SERIAL NOT NULL,
    "name" TEXT NOT NULL,
    "class" TEXT NOT NULL,
    "roll_no" TEXT NOT NULL,
    "is_verified" BOOLEAN NOT NULL DEFAULT false,
    "is_deleted" BOOLEAN NOT NULL DEFAULT false,
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "verified_at" TIMESTAMP(3),
    "details" JSON,
    "phone" TEXT,
    "email" TEXT,
    "otp" TEXT,
    "otp_expires_at" TIMESTAMP(3),

    CONSTRAINT "register_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "register_roll_no_class_key" ON "public"."register"("roll_no", "class");
