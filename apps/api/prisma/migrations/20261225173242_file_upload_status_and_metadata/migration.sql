-- AlterEnum
BEGIN;
CREATE TYPE "FileStatus_new" AS ENUM ('PENDING', 'AVAILABLE', 'FAILED', 'DELETED');
ALTER TABLE "public"."files" ALTER COLUMN "status" DROP DEFAULT;
ALTER TABLE "files" ALTER COLUMN "status" TYPE "FileStatus_new" USING ("status"::text::"FileStatus_new");
ALTER TYPE "FileStatus" RENAME TO "FileStatus_old";
ALTER TYPE "FileStatus_new" RENAME TO "FileStatus";
DROP TYPE "public"."FileStatus_old";
ALTER TABLE "files" ALTER COLUMN "status" SET DEFAULT 'PENDING';
COMMIT;

-- AlterTable
ALTER TABLE "files" ADD COLUMN     "completed_at" TIMESTAMP(3),
ADD COLUMN     "declared_mime_type" TEXT NOT NULL,
ADD COLUMN     "failure_reason" TEXT;

