-- AlterTable
ALTER TABLE "public"."register" ADD COLUMN     "password_hash" TEXT,
ADD COLUMN     "reset_otp" TEXT,
ADD COLUMN     "reset_otp_exp" TIMESTAMP(3);
