import { useEffect, useRef, useState } from 'react';
import {
  ALLOWED_UPLOAD_MIME_TYPES,
  CSRF_HEADER_NAME,
  FILES_ENDPOINTS,
  isAllowedUploadMimeType,
  MAX_UPLOAD_SIZE_BYTES,
  type CompleteUploadResponse,
  type DownloadUrlResponse,
  type FileSummary,
  type InitiateUploadResponse,
  type ListFilesResponse,
} from '@secureshare/shared';
import {
  ApiError,
  apiRequest,
  fetchCsrfToken,
  formatBytes,
  formatDateTime,
  formatFileType,
  triggerDirectDownload,
} from './api.js';
import { FileSharesPanel } from './FileSharesPanel.js';

function uploadDirectToStorage(
  uploadUrl: string,
  headers: Record<string, string>,
  file: File,
  onProgress: (percent: number) => void,
): Promise<void> {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open('PUT', uploadUrl);

    for (const [key, value] of Object.entries(headers)) {
      xhr.setRequestHeader(key, value);
    }

    xhr.upload.onprogress = (event) => {
      if (event.lengthComputable && event.total > 0) {
        onProgress(Math.round((event.loaded / event.total) * 100));
      }
    };

    xhr.onload = () => {
      if (xhr.status >= 200 && xhr.status < 300) {
        onProgress(100);
        resolve();
      } else {
        reject(new Error(`Storage upload failed with status ${xhr.status}.`));
      }
    };

    xhr.onerror = () => {
      reject(new Error('Direct upload to object storage failed.'));
    };

    xhr.onabort = () => {
      reject(new Error('Upload was cancelled.'));
    };

    xhr.send(file);
  });
}

type UploadPhase =
  | { kind: 'idle' }
  | { kind: 'uploading'; progress: number; stage: string }
  | { kind: 'success'; message: string }
  | { kind: 'error'; message: string };

export function FileUploads({
  onSessionExpired,
}: {
  onSessionExpired: () => void;
}) {
  const inputRef = useRef<HTMLInputElement | null>(null);
  const uploadInFlightRef = useRef(false);
  const [files, setFiles] = useState<FileSummary[]>([]);
  const [listLoading, setListLoading] = useState(true);
  const [listError, setListError] = useState<string | null>(null);
  const [reloadTick, setReloadTick] = useState(0);
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [uploadState, setUploadState] = useState<UploadPhase>({ kind: 'idle' });
  const [downloadingId, setDownloadingId] = useState<string | null>(null);
  const [downloadError, setDownloadError] = useState<string | null>(null);
  const [sharingFileId, setSharingFileId] = useState<string | null>(null);

  useEffect(() => {
    const controller = new AbortController();

    async function loadFiles(): Promise<void> {
      setListLoading(true);
      setListError(null);
      try {
        const data = await apiRequest<ListFilesResponse>(FILES_ENDPOINTS.list, {
          credentials: 'include',
          signal: controller.signal,
          fallbackError: 'Could not load your files.',
        });
        setFiles(data.files);
      } catch (error: unknown) {
        if (error instanceof DOMException && error.name === 'AbortError') {
          return;
        }
        if (error instanceof ApiError && error.status === 401) {
          onSessionExpired();
          return;
        }
        setListError(
          error instanceof Error ? error.message : 'Could not load your files.',
        );
      } finally {
        if (!controller.signal.aborted) {
          setListLoading(false);
        }
      }
    }

    void loadFiles();
    return () => {
      controller.abort();
    };
  }, [reloadTick, onSessionExpired]);

  function validateSelectedFile(file: File): string | null {
    if (file.size <= 0) {
      return 'Empty files cannot be uploaded.';
    }
    if (file.size > MAX_UPLOAD_SIZE_BYTES) {
      return 'File exceeds the maximum allowed size of 25 MB.';
    }
    const normalizedType = file.type.trim().toLowerCase();
    if (!isAllowedUploadMimeType(normalizedType)) {
      return 'Unsupported file type. Allowed types: PDF, PNG, JPEG, plain text.';
    }
    return null;
  }

  function handleFileChange(event: React.ChangeEvent<HTMLInputElement>): void {
    const file = event.target.files?.[0] ?? null;
    setUploadState({ kind: 'idle' });
    setSelectedFile(file);

    if (file) {
      const validationError = validateSelectedFile(file);
      if (validationError) {
        setUploadState({ kind: 'error', message: validationError });
      }
    }
  }

  async function handleUpload(): Promise<void> {
    if (!selectedFile || uploadInFlightRef.current) {
      return;
    }
    const validationError = validateSelectedFile(selectedFile);
    if (validationError) {
      setUploadState({ kind: 'error', message: validationError });
      return;
    }

    uploadInFlightRef.current = true;
    let initiatedFileId: string | null = null;
    let csrfToken: string | null = null;
    let transferCompleted = false;

    try {
      setUploadState({
        kind: 'uploading',
        progress: 0,
        stage: 'Preparing secure upload...',
      });

      csrfToken = await fetchCsrfToken();

      const initiated = await apiRequest<InitiateUploadResponse>(
        FILES_ENDPOINTS.initiateUpload,
        {
          method: 'POST',
          credentials: 'include',
          headers: {
            'Content-Type': 'application/json',
            [CSRF_HEADER_NAME]: csrfToken,
          },
          body: JSON.stringify({
            originalName: selectedFile.name,
            contentType: selectedFile.type.trim().toLowerCase(),
            sizeBytes: selectedFile.size,
          }),
          fallbackError: 'Could not initiate upload.',
        },
      );
      initiatedFileId = initiated.fileId;

      setUploadState({
        kind: 'uploading',
        progress: 0,
        stage: 'Uploading directly to storage...',
      });

      await uploadDirectToStorage(
        initiated.uploadUrl,
        initiated.uploadHeaders,
        selectedFile,
        (progress) => {
          setUploadState({
            kind: 'uploading',
            progress,
            stage: 'Uploading directly to storage...',
          });
        },
      );
      transferCompleted = true;

      setUploadState({
        kind: 'uploading',
        progress: 100,
        stage: 'Verifying uploaded file...',
      });

      const completed = await apiRequest<CompleteUploadResponse>(
        FILES_ENDPOINTS.completeUpload(initiated.fileId),
        {
          method: 'POST',
          credentials: 'include',
          headers: {
            [CSRF_HEADER_NAME]: csrfToken,
          },
          fallbackError: 'Uploaded file failed server verification.',
        },
      );

      setFiles((prev) => [
        completed.file,
        ...prev.filter((item) => item.id !== completed.file.id),
      ]);
      setSelectedFile(null);
      if (inputRef.current) {
        inputRef.current.value = '';
      }
      setUploadState({
        kind: 'success',
        message: `Uploaded "${completed.file.originalName}" successfully.`,
      });
    } catch (error: unknown) {
      if (error instanceof ApiError && error.status === 401) {
        onSessionExpired();
        return;
      }
      if (initiatedFileId && csrfToken && !transferCompleted) {
        try {
          await fetch(FILES_ENDPOINTS.cancelUpload(initiatedFileId), {
            method: 'DELETE',
            credentials: 'include',
            headers: {
              [CSRF_HEADER_NAME]: csrfToken,
            },
          });
        } catch {
          // Best-effort cleanup for abandoned pending upload
        }
      }
      const message =
        error instanceof Error
          ? error.message
          : 'Upload failed. Please try again.';
      setUploadState({ kind: 'error', message });
    } finally {
      uploadInFlightRef.current = false;
    }
  }

  async function handleDownload(fileId: string): Promise<void> {
    if (downloadingId !== null) {
      return;
    }

    setDownloadError(null);
    setDownloadingId(fileId);

    try {
      const payload = await apiRequest<DownloadUrlResponse>(
        FILES_ENDPOINTS.download(fileId),
        {
          credentials: 'include',
          fallbackError: 'Could not prepare download link.',
        },
      );
      triggerDirectDownload(payload.downloadUrl);
    } catch (error: unknown) {
      if (error instanceof ApiError && error.status === 401) {
        onSessionExpired();
        return;
      }
      const message =
        error instanceof Error
          ? error.message
          : 'Could not download file. Please try again.';
      setDownloadError(message);
    } finally {
      setDownloadingId(null);
    }
  }

  const isUploading = uploadState.kind === 'uploading';
  const validationError = selectedFile ? validateSelectedFile(selectedFile) : null;

  return (
    <div className="files-stack">
      <section className="panel" aria-labelledby="uploads-title">
        <div className="panel-header">
          <div>
            <h2 id="uploads-title" className="panel-title">
              Upload a file
            </h2>
            <p className="panel-description">
              Allowed types: PDF, PNG, JPEG, plain text &middot; Maximum size: 25
              MB
            </p>
          </div>
        </div>

        <div className="upload-form">
          <div className="upload-row">
            <label className="field-label" htmlFor="file-upload-input">
              Select file
            </label>
            <input
              ref={inputRef}
              id="file-upload-input"
              className="file-input"
              type="file"
              accept={ALLOWED_UPLOAD_MIME_TYPES.join(',')}
              onChange={handleFileChange}
              disabled={isUploading}
            />
            <button
              type="button"
              className="button button-primary"
              onClick={() => void handleUpload()}
              disabled={!selectedFile || Boolean(validationError) || isUploading}
            >
              {isUploading ? 'Uploading...' : 'Upload'}
            </button>
          </div>

          {selectedFile ? (
            <div className="selected-file">
              <span className="selected-name">{selectedFile.name}</span>
              <span className="selected-size">
                {formatBytes(selectedFile.size)}
              </span>
            </div>
          ) : null}

          {uploadState.kind === 'uploading' ? (
            <div className="progress-block" aria-live="polite">
              <div className="progress-meta">
                <span>{uploadState.stage}</span>
                <span>{uploadState.progress}%</span>
              </div>
              <progress
                className="progress-bar"
                value={uploadState.progress}
                max={100}
              />
            </div>
          ) : null}

          {uploadState.kind === 'success' ? (
            <p className="alert alert-success" role="status">
              {uploadState.message}
            </p>
          ) : null}

          {uploadState.kind === 'error' ? (
            <p className="alert alert-error" role="alert">
              {uploadState.message}
            </p>
          ) : null}
        </div>
      </section>

      <section className="panel" aria-labelledby="files-list-title">
        <div className="panel-header">
          <div>
            <h2 id="files-list-title" className="panel-title">
              Your files
            </h2>
            <p className="panel-description">
              Download verified files or manage expiring share links.
            </p>
          </div>
          <button
            type="button"
            className="button button-secondary button-compact"
            onClick={() => setReloadTick((prev) => prev + 1)}
            disabled={listLoading}
          >
            Refresh
          </button>
        </div>

        {listError ? (
          <div className="alert alert-error" role="alert">
            <span>{listError}</span>
            <button
              type="button"
              className="button button-secondary button-compact"
              onClick={() => setReloadTick((prev) => prev + 1)}
            >
              Retry
            </button>
          </div>
        ) : null}

        {downloadError ? (
          <p className="alert alert-error" role="alert">
            {downloadError}
          </p>
        ) : null}

        {listLoading ? (
          <p className="state-message" role="status">
            Loading files...
          </p>
        ) : listError ? null : files.length === 0 ? (
          <div className="empty-state">
            <p className="empty-title">No files uploaded yet</p>
            <p className="empty-description">
              Upload a PDF, PNG, JPEG, or plain text file above to get started.
            </p>
          </div>
        ) : (
          <ul className="files-list" aria-label="Uploaded files">
            {files.map((file) => {
              const isDownloading = downloadingId === file.id;
              const isSharing = sharingFileId === file.id;
              const sharePanelId = `share-panel-${file.id}`;
              const uploadedAt = file.completedAt ?? file.createdAt;
              return (
                <li key={file.id} className="file-row-container">
                  <div className="file-row">
                    <div className="file-row-main">
                      <span className="file-row-name">{file.originalName}</span>
                      <span className="file-row-meta">
                        <span title={file.mimeType}>
                          {formatFileType(file.mimeType)}
                        </span>{' '}
                        &middot; {formatBytes(file.sizeBytes)} &middot; Uploaded{' '}
                        {formatDateTime(uploadedAt)}
                      </span>
                    </div>
                    <div className="file-row-actions">
                      <span className="status-pill pill-success">
                        {file.status === 'AVAILABLE'
                          ? 'Available'
                          : file.status}
                      </span>
                      <button
                        type="button"
                        className="button button-secondary button-compact"
                        aria-expanded={isSharing}
                        aria-controls={isSharing ? sharePanelId : undefined}
                        onClick={() =>
                          setSharingFileId(isSharing ? null : file.id)
                        }
                      >
                        Share
                      </button>
                      <button
                        type="button"
                        className="button button-secondary button-compact"
                        onClick={() => void handleDownload(file.id)}
                        disabled={downloadingId !== null}
                      >
                        {isDownloading ? 'Preparing...' : 'Download'}
                      </button>
                    </div>
                  </div>
                  {isSharing ? (
                    <div id={sharePanelId}>
                      <FileSharesPanel
                        fileId={file.id}
                        fileName={file.originalName}
                        onClose={() => setSharingFileId(null)}
                        onSessionExpired={onSessionExpired}
                      />
                    </div>
                  ) : null}
                </li>
              );
            })}
          </ul>
        )}
      </section>
    </div>
  );
}
