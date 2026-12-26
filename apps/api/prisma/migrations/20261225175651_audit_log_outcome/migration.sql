-- CreateEnum
CREATE TYPE "AuditOutcome" AS ENUM ('SUCCESS', 'FAILURE');

-- AlterTable
ALTER TABLE "audit_logs" ADD COLUMN     "outcome" "AuditOutcome" NOT NULL DEFAULT 'SUCCESS';

-- CreateIndex
CREATE INDEX "audit_logs_outcome_created_at_idx" ON "audit_logs"("outcome", "created_at");

