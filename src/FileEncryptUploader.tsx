import React, { useState, useRef, type ChangeEvent } from 'react';

/**
 * Configuration constants
 */
const FILE_READ_CHUNK_SIZE = 64 * 1024 * 1024; // 64 MiB – read from disk in these chunks
const UPLOAD_CHUNK_SIZE = 4 * 1024 * 1024;     // 4 MiB – upload to server in these chunks
const PBKDF2_ITERATIONS = 100000;              // PBKDF2 iterations for key derivation
const MAX_UPLOAD_RETRIES = 3;                  // Number of retries per upload chunk
const UPLOAD_ENDPOINT = '/upload-chunk';       // Server endpoint that accepts chunks

/**
 * Type for the component's state
 */
interface UploadState {
  file: File | null;
  password: string;
  password2: string;
  isProcessing: boolean;
  progress: number;            // 0–100
  status: string;
  status2: string;
  uploadedChunkCount: number;  // number of 4 MiB upload chunks successfully sent
  totalUploadChunks: number;   // total number of 4 MiB upload chunks for this file
}

const button_style = "bg-[#fbf0df] text-[#1a1a1a] border-0 px-5 py-1.5 rounded-lg font-bold transition-all duration-100 hover:bg-[#f3d5a3] hover:-translate-y-px cursor-pointer whitespace-nowrap"
const input_style = "w-full flex-1 bg-transparent border-1 text-[#fbf0df] font-mono text-base py-1.5 px-2 outline-none focus:text-white placeholder-[#fbf0df]/40"
/**
 * FileEncryptUploader Component
 *
 * - User selects a file and provides a password.
 * - The file is read in 64 MiB segments.
 * - Each segment is encrypted with AES‑256‑GCM using a key derived from the password.
 * - Encrypted segments are split into 4 MiB upload chunks and sent to the server.
 * - All encryption and key derivation use the Web Crypto API.
 * - Progress is displayed, and uploads can be cancelled at any time.
 */
const FileEncryptUploader: React.FC = () => {
  // --- State ---
  const [state, setState] = useState<UploadState>({
    file: null,
    password: '',
    password2: '',
    isProcessing: false,
    progress: 0,
    status: '',
    status2: '',
    uploadedChunkCount: 0,
    totalUploadChunks: 0,
  });
  const [encryptedSegmentSizes, setEncryptedSegmentSizes] = useState<number[]>([]);

  // --- Refs ---
  const abortControllerRef = useRef<AbortController | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);

  // ----------------------------------------------------------------------
  // Crypto helpers (Web Crypto API)
  // ----------------------------------------------------------------------

  // ----------------------------------------------------------------------
  // Utility: Compute SHA‑256 hash of a string (for fileId)
  // ----------------------------------------------------------------------
  const sha256 = async (message: string): Promise<string> => {
    const encoder = new TextEncoder();
    const data = encoder.encode(message);
    const hashBuffer = await crypto.subtle.digest('SHA-256', data);
    const hashArray = Array.from(new Uint8Array(hashBuffer));
    return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
  };

  /**
   * Derives an AES‑GCM key from a password and salt using PBKDF2.
   */
  const deriveKey = async (password: string, salt: Uint8Array): Promise<CryptoKey> => {
    const enc = new TextEncoder();
    const keyMaterial = await crypto.subtle.importKey(
      'raw',
      enc.encode(password),
      'PBKDF2',
      false,
      ['deriveKey']
    );

    return crypto.subtle.deriveKey(
      {
        name: 'PBKDF2',
        salt,
        iterations: PBKDF2_ITERATIONS,
        hash: 'SHA-256',
      },
      keyMaterial,
      { name: 'AES-GCM', length: 256 },
      true,
      ['encrypt']
    );
  };

  /**
   * Encrypts a single ArrayBuffer with AES‑GCM using the given key.
   * Returns a new ArrayBuffer containing: IV (12 bytes) + ciphertext.
   */
  const encryptChunk = async (
    key: CryptoKey,
    plaintext: ArrayBuffer
  ): Promise<ArrayBuffer> => {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ciphertext = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv },
      key,
      plaintext
    );
    // Combine IV + ciphertext
    const combined = new Uint8Array(iv.length + ciphertext.byteLength);
    combined.set(iv, 0);
    combined.set(new Uint8Array(ciphertext), iv.length);
    return combined.buffer;
  };

  // ----------------------------------------------------------------------
  // File reading (streaming)
  // ----------------------------------------------------------------------

  /**
   * Generator that reads a File in chunks of size `chunkSize` bytes.
   */
  async function* readFileInChunks(
    file: File,
    chunkSize: number
  ): AsyncGenerator<ArrayBuffer, void, unknown> {
    let offset = 0;
    while (offset < file.size) {
      const slice = file.slice(offset, offset + chunkSize);
      const arrayBuffer = await slice.arrayBuffer();
      yield arrayBuffer;
      offset += chunkSize;
    }
  }

  // ----------------------------------------------------------------------
  // Upload helpers
  // ----------------------------------------------------------------------

  /**
   * Upload a single 4 MiB chunk to the server with retries.
   */
  const uploadChunk = async (
    chunkData: ArrayBuffer,
    chunkIndex: number,
    totalChunks: number,
    fileId: string,
    signal: AbortSignal
  ): Promise<void> => {
    const formData = new FormData();
    formData.append('chunk', new Blob([chunkData]));
    formData.append('index', chunkIndex.toString());
    formData.append('total', totalChunks.toString());
    formData.append('fileId', fileId);

    let lastError: Error | null = null;
    for (let attempt = 1; attempt <= MAX_UPLOAD_RETRIES; attempt++) {
      try {
        const response = await fetch(UPLOAD_ENDPOINT, {
          method: 'POST',
          body: formData,
          signal,
        });
        if (!response.ok) {
          throw new Error(`HTTP ${response.status}`);
        }
        return; // Success
      } catch (err) {
        // AbortError should be re‑thrown immediately
        if (err instanceof Error && err.name === 'AbortError') {
          throw err;
        }
        lastError = err instanceof Error ? err : new Error(String(err));
        if (attempt === MAX_UPLOAD_RETRIES) {
          throw lastError;
        }
        // Exponential backoff: 1s, 2s, 4s…
        await new Promise((resolve) => setTimeout(resolve, 1000 * Math.pow(2, attempt - 1)));
      }
    }
  };

  // ----------------------------------------------------------------------
  // Main upload process
  // ----------------------------------------------------------------------

  const startDownload = async () => {
    const { password2 } = state;

    if (!password2) {
      setState((prev) => ({ ...prev, status2: 'لطفا رمز دانلود را وارد کنید' }));
      return;
    }

    const url = new URL('/download', location.href);
    url.searchParams.append('password', password2)
    window.open(url.href, '_blank')

  }
  const startUpload = async () => {
    const { file, password } = state;
    if (!file || !password) {
      setState((prev) => ({ ...prev, status: 'لطفا یک فایل انتخاب کرده و یک رمز مشخص کنید' }));
      return;
    }

    // Reset state for a new upload
    setEncryptedSegmentSizes([]);
    setState((prev) => ({
      ...prev,
      isProcessing: true,
      progress: 0,
      status: 'در حال شروع...',
      uploadedChunkCount: 0,
      totalUploadChunks: 0,
    }));

    // Create a fresh AbortController
    abortControllerRef.current = new AbortController();
    const signal = abortControllerRef.current.signal;

    try {
      // 1. Derive a single AES key from the password (using a random salt)
      const salt = crypto.getRandomValues(new Uint8Array(16));
      const key = await deriveKey(password, salt);
      setState((prev) => ({ ...prev, status: 'در حال ساخت کلید...' }));

      // 2. We need to know the total number of *upload* chunks ahead of time
      //    for progress calculation. Each 64 MiB plaintext chunk expands slightly
      //    (16 bytes overhead) and is then split into 4 MiB pieces.
      const plaintextChunksCount = Math.ceil(file.size / FILE_READ_CHUNK_SIZE);
      let totalUploadChunks = 0;
      for (let i = 0; i < plaintextChunksCount; i++) {
        const plainChunkSize = Math.min(FILE_READ_CHUNK_SIZE, file.size - i * FILE_READ_CHUNK_SIZE);
        // Encrypted size = plainChunkSize + 28 bytes (for GCM tag) + 12 bytes (IV)
        // Actually, AES‑GCM adds a 16‑byte authentication tag, so total overhead is 12+16=28 bytes.
        const encryptedSize = plainChunkSize + 28;
        totalUploadChunks += Math.ceil(encryptedSize / UPLOAD_CHUNK_SIZE);
      }
      setState((prev) => ({ ...prev, totalUploadChunks }));

      // 3. Generate a unique ID for this upload session
      const fileId = await sha256(password);

      // 4. Process the file in 64 MiB chunks
      let uploadChunkIndex = 0;
      let uploadedBytes = 0;

      for await (const plainChunk of readFileInChunks(file, FILE_READ_CHUNK_SIZE)) {
        if (signal.aborted) break;

        setState((prev) => ({ ...prev, status: 'در حال رمز نگاری...' }));

        // Encrypt this 64 MiB chunk
        const encryptedChunk = await encryptChunk(key, plainChunk);
        const encryptedSize = encryptedChunk.byteLength; // IV (12) + ciphertext (incl. tag)
        setEncryptedSegmentSizes(prev => [...prev, encryptedSize]);

        // Split the encrypted chunk into 4 MiB upload chunks
        const uploadChunks: ArrayBuffer[] = [];
        for (let offset = 0; offset < encryptedChunk.byteLength; offset += UPLOAD_CHUNK_SIZE) {
          const end = Math.min(offset + UPLOAD_CHUNK_SIZE, encryptedChunk.byteLength);
          uploadChunks.push(encryptedChunk.slice(offset, end));
        }

        // Upload each 4 MiB chunk sequentially
        for (const chunk of uploadChunks) {
          if (signal.aborted) break;

          await uploadChunk(chunk, uploadChunkIndex, totalUploadChunks, fileId, signal);

          uploadChunkIndex++;
          uploadedBytes += plainChunk.byteLength; // Approximate for progress (can be more precise)
          const percent = Math.min((uploadedBytes / file.size) * 100, 100);
          setState((prev) => ({
            ...prev,
            progress: percent,
            uploadedChunkCount: uploadChunkIndex,
            status: `در حال آپلود پارت ${uploadChunkIndex} از ${totalUploadChunks}`,
          }));
        }
      }

      if (!signal.aborted) {
        // 5. After all chunks are uploaded, send the salt (needed for decryption)
        //    and any final metadata. Here we'll send it as an extra request.
        const metadataForm = new FormData();
        metadataForm.append('fileId', fileId);
        metadataForm.append('salt', new Blob([salt]));
        metadataForm.append('originalFileName', file.name);
        metadataForm.append('totalChunks', totalUploadChunks.toString());
        metadataForm.append('segmentSizes', JSON.stringify(encryptedSegmentSizes));

        const response = await fetch('/upload-complete', {
          method: 'POST',
          body: metadataForm,
          signal,
        });
        if (!response.ok) {
          throw new Error('Failed to finalize upload');
        }

        setState((prev) => ({
          ...prev,
          status: 'تمام!',
          progress: 100,
        }));
      } else {
        setState((prev) => ({ ...prev, status: 'لغو آپلود.' }));
      }
    } catch (err) {
      if (err instanceof Error && err.name === 'AbortError') {
        setState((prev) => ({ ...prev, status: 'لغو آپلود.' }));
      } else {
        const message = err instanceof Error ? err.message : 'Unknown error';
        setState((prev) => ({ ...prev, status: `خطا: ${message}` }));
        console.error(err);
      }
    } finally {
      setState((prev) => ({ ...prev, isProcessing: false }));
      abortControllerRef.current = null;
    }
  };

  const cancelUpload = () => {
    abortControllerRef.current?.abort();
  };

  const resetForm = () => {
    if (state.isProcessing) {
      cancelUpload();
    }
    setState({
      file: null,
      password: '',
      password2: '',
      isProcessing: false,
      progress: 0,
      status: '',
      status2: '',
      uploadedChunkCount: 0,
      totalUploadChunks: 0,
    });
    if (fileInputRef.current) {
      fileInputRef.current.value = '';
    }
  };

  const handleFileChange = (e: ChangeEvent<HTMLInputElement>) => {
    const files = e.target.files;
    setState((prev) => ({ ...prev, file: files?.[0] || null }));
  };

  const handlePasswordChange = (e: ChangeEvent<HTMLInputElement>) => {
    setState((prev) => ({ ...prev, password: e.target.value }));
  };
  const handlePassword2Change = (e: ChangeEvent<HTMLInputElement>) => {
    setState((prev) => ({ ...prev, password2: e.target.value }));
  };

  // ----------------------------------------------------------------------
  // Render
  // ----------------------------------------------------------------------
  const { file, password, password2, isProcessing, progress, status, status2, uploadedChunkCount, totalUploadChunks } =
    state;

  return (
    <div style={{ maxWidth: 600, margin: '2rem auto', fontFamily: 'system-ui, sans-serif' }}>
      <h2 className="text-2xl mb-8 text-center">ارسال فایل با رمز نگاری</h2>

      <div style={{ marginBottom: '1.5rem' }}>
        <label className="block">
          1- فایل مورد نظر را انتخاب کنید
          <input
            type="file"
            ref={fileInputRef}
            onChange={handleFileChange}
            disabled={isProcessing}
            className={input_style}
          />
        </label>
        {file && (
          <p style={{ margin: '0.5rem 0', fontSize: '0.9rem', color: '#555' }}>
            📄 {file.name} ({(file.size / (1024 * 1024)).toFixed(2)} MB)
          </p>
        )}
      </div>

      <div style={{ marginBottom: '1.5rem' }}>
        <label className="block">
          2- یک رمز وارد کنید
          <input
            type="password"
            value={password}
            onChange={handlePasswordChange}
            disabled={isProcessing}
            placeholder="مثلا: پاورقی"
            className={input_style}
          />
        </label>
        <small style={{ color: '#ccc' }}>
          به این رمز برای دریافت فایل نیاز هست
        </small>
      </div>

      {isProcessing && (
        <div style={{ marginBottom: '1.5rem' }}>
          <progress value={progress} max="100" style={{ width: '100%', height: '20px' }} />
          <p style={{ margin: '0.5rem 0' }}>
            {status}
            {totalUploadChunks > 0 && ` (${uploadedChunkCount}/${totalUploadChunks} chunks)`}
          </p>
        </div>
      )}

      {!isProcessing && status && (
        <p style={{ marginBottom: '1rem', color: status.includes('Error') ? 'red' : 'green' }}>
          {status}
        </p>
      )}

      <div style={{ display: 'flex', gap: '1rem' }}>
        {!isProcessing ? (
          <>
            <button onClick={startUpload} disabled={!file || !password} className={button_style}>
              رمز نگاری و آپلود
            </button>
            <button onClick={resetForm} className={button_style}>شروع دوباره</button>
          </>
        ) : (
          <button onClick={cancelUpload} className={button_style}>
            لغو آپلود
          </button>
        )}
      </div>

      <hr style={{ margin: '2rem 0' }} />

      <h2 className="text-2xl mb-8 text-center">دریافت فایل</h2>

      <div style={{ marginBottom: '1.5rem' }}>
        <label className="block">
          رمز فایل را اینجا وارد کنید
          <input
            type="password2"
            value={password2}
            onChange={handlePassword2Change}
            disabled={isProcessing}
            className={input_style}
          />
        </label>
        <small style={{ color: '#ccc' }}>
          به این رمز برای دریافت فایل نیاز هست
        </small>
      </div>

      {!isProcessing && status2 && (
        <p style={{ marginBottom: '1rem', color: status2.includes('Error') ? 'red' : 'green' }}>
          {status2}
        </p>
      )}

      <div style={{ display: 'flex', gap: '1rem' }}>
        {!isProcessing ? (
          <>
            <button onClick={startDownload} disabled={!password2} className={button_style}>
              دریافت فایل
            </button>
          </>
        ) : (
          <></>
        )}
      </div>

    </div>
  );
};

export default FileEncryptUploader;