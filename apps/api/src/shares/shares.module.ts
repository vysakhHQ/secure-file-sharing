import { Module } from '@nestjs/common';
import { AuthModule } from '../auth/auth.module.js';
import { FileSharesController } from './file-shares.controller.js';
import { PublicSharesController } from './public-shares.controller.js';
import { SharesService } from './shares.service.js';

@Module({
  imports: [AuthModule],
  controllers: [FileSharesController, PublicSharesController],
  providers: [SharesService],
})
export class SharesModule {}
