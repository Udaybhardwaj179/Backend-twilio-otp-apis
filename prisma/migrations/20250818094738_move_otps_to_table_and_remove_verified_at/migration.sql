/*
  Warnings:

  - You are about to drop the column `otp` on the `register` table. All the data in the column will be lost.
  - You are about to drop the column `otp_expires_at` on the `register` table. All the data in the column will be lost.
  - You are about to drop the column `reset_otp` on the `register` table. All the data in the column will be lost.
  - You are about to drop the column `reset_otp_exp` on the `register` table. All the data in the column will be lost.
  - You are about to drop the column `verified_at` on the `register` table. All the data in the column will be lost.

*/
-- CreateEnum
CREATE TYPE "public"."OtpPurpose" AS ENUM ('ACCOUNT_VERIFY', 'PASSWORD_RESET');

-- AlterTable
ALTER TABLE "public"."register" DROP COLUMN "otp",
DROP COLUMN "otp_expires_at",
DROP COLUMN "reset_otp",
DROP COLUMN "reset_otp_exp",
DROP COLUMN "verified_at";

-- CreateTable
CREATE TABLE "public"."otp_token" (
    "id" SERIAL NOT NULL,
    "user_id" INTEGER NOT NULL,
    "purpose" "public"."OtpPurpose" NOT NULL,
    "code" TEXT NOT NULL,
    "expires_at" TIMESTAMP(3) NOT NULL,
    "consumed_at" TIMESTAMP(3),
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "otp_token_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "otp_token_user_id_purpose_code_idx" ON "public"."otp_token"("user_id", "purpose", "code");

-- CreateIndex
CREATE INDEX "otp_token_expires_at_idx" ON "public"."otp_token"("expires_at");

-- AddForeignKey
ALTER TABLE "public"."otp_token" ADD CONSTRAINT "otp_token_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "public"."register"("id") ON DELETE CASCADE ON UPDATE CASCADE;
