-- AlterTable
ALTER TABLE "sessions" ADD COLUMN     "csrf_token" TEXT NOT NULL;

-- AlterTable
ALTER TABLE "users" ADD COLUMN     "avatar_url" TEXT,
ADD COLUMN     "google_sub" TEXT,
ADD COLUMN     "last_login_at" TIMESTAMP(3);

-- CreateTable
CREATE TABLE "oidc_auth_attempts" (
    "id" UUID NOT NULL,
    "state_hash" TEXT NOT NULL,
    "binding_token_hash" TEXT NOT NULL,
    "nonce" TEXT NOT NULL,
    "code_verifier" TEXT NOT NULL,
    "expires_at" TIMESTAMP(3) NOT NULL,
    "consumed_at" TIMESTAMP(3),
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "oidc_auth_attempts_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "oidc_auth_attempts_state_hash_key" ON "oidc_auth_attempts"("state_hash");

-- CreateIndex
CREATE INDEX "oidc_auth_attempts_expires_at_idx" ON "oidc_auth_attempts"("expires_at");

-- CreateIndex
CREATE UNIQUE INDEX "users_google_sub_key" ON "users"("google_sub");

