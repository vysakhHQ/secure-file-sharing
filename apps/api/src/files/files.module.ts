import { Module } from '@nestjs/common';
import { AuthModule } from '../auth/auth.module.js';
import { FileAuthorizationService } from './file-authorization.service.js';
import { FilesController } from './files.controller.js';
import { FilesService } from './files.service.js';

@Module({
  imports: [AuthModule],
  controllers: [FilesController],
  providers: [FileAuthorizationService, FilesService],
  exports: [FileAuthorizationService],
})
export class FilesModule {}
