import { serve } from "bun";
import index from "./index.html";

// In-memory tracker for uploads (in production consider a persistent store)
interface UploadTracker {
  totalChunks: number;
  receivedChunks: Set<number>;
  originalFileName?: string;
  salt?: Uint8Array;
  complete: boolean;
}
const uploads = new Map<string, UploadTracker>();

// Temporary directory for chunk storage
const UPLOAD_DIR = "./uploads";
await Bun.$`mkdir -p ${UPLOAD_DIR}`;

// ----------------------------------------------------------------------
// Crypto helpers (using Web Crypto API available in Bun)
// ----------------------------------------------------------------------
async function sha256(message: string): Promise<string> {
  const encoder = new TextEncoder();
  const data = encoder.encode(message);
  const hashBuffer = await crypto.subtle.digest("SHA-256", data);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  return hashArray.map(b => b.toString(16).padStart(2, "0")).join("");
}

async function deriveKey(password: string, salt: Uint8Array): Promise<CryptoKey> {
  const enc = new TextEncoder();
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    enc.encode(password),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: Buffer.from(salt),
      iterations: 100000,
      hash: "SHA-256",
    },
    keyMaterial,
    { name: "AES-GCM", length: 256 },
    true,
    ["decrypt"]
  );
}

const server = serve({
  routes: {
    // Serve index.html for all unmatched routes.
    "/*": index,

    // --------------------------------------------------------------------
    // Upload chunk endpoint
    // --------------------------------------------------------------------
    "/upload-chunk": {
      async POST(req) {
        try {
          const formData = await req.formData();
          const chunkFile = formData.get("chunk");
          const index = formData.get("index");
          const total = formData.get("total");
          const fileId = formData.get("fileId")?.toString();

          if (!chunkFile || !(chunkFile instanceof Blob)) {
            return new Response("Missing or invalid chunk", { status: 400 });
          }
          if (!index || !total || !fileId) {
            return new Response("Missing metadata fields", { status: 400 });
          }

          const chunkIndex = parseInt(index.toString(), 10);
          const totalChunks = parseInt(total.toString(), 10);

          // Create/update tracker
          let tracker = uploads.get(fileId);
          if (!tracker) {
            tracker = {
              totalChunks,
              receivedChunks: new Set(),
              complete: false,
            };
            uploads.set(fileId, tracker);
          } else if (tracker.totalChunks !== totalChunks) {
            return new Response("Inconsistent totalChunks", { status: 400 });
          }

          // Ensure directory exists
          const chunkDir = `${UPLOAD_DIR}/${fileId}`;
          await Bun.$`mkdir -p ${chunkDir}`.quiet();

          // Write chunk to disk
          const chunkPath = `${chunkDir}/chunk_${chunkIndex}`;
          await Bun.write(chunkPath, chunkFile);

          // Mark as received
          tracker.receivedChunks.add(chunkIndex);

          console.log(`Received chunk ${chunkIndex + 1}/${totalChunks} for ${fileId}`);

          return Response.json({ success: true, received: tracker.receivedChunks.size, size: chunkFile.size });
        } catch (err) {
          console.error("Upload chunk error:", err);
          return new Response("Internal server error", { status: 500 });
        }
      },
    },

    // --------------------------------------------------------------------
    // Upload complete endpoint
    // --------------------------------------------------------------------
    "/upload-complete": {
      async POST(req) {
        try {
          const formData = await req.formData();
          const fileId = formData.get("fileId")?.toString();
          const saltBlob = formData.get("salt");
          const originalFileName = formData.get("originalFileName")?.toString();
          const totalChunksStr = formData.get("totalChunks")?.toString();
          // const segmentSizesStr = formData.get("segmentSizes")?.toString() ?? '[]';
          // if (!segmentSizesStr) {
          //   return new Response("Missing segmentSizes", { status: 400 });
          // }
          const segmentSizes: number[] = [];//JSON.parse(segmentSizesStr);

          if (!fileId || !saltBlob || !(saltBlob instanceof Blob) || !totalChunksStr) {
            return new Response("Missing required fields", { status: 400 });
          }

          const totalChunks = parseInt(totalChunksStr, 10);
          const tracker = uploads.get(fileId);

          if (!tracker) {
            return new Response("Unknown fileId", { status: 404 });
          }

          if (tracker.receivedChunks.size !== totalChunks) {
            return new Response(
              `Missing chunks: received ${tracker.receivedChunks.size}/${totalChunks}`,
              { status: 400 }
            );
          }

          // Read salt as ArrayBuffer
          const salt = new Uint8Array(await saltBlob.arrayBuffer());

          // Combine all chunks in order
          const chunkDir = `${UPLOAD_DIR}/${fileId}`;
          const finalFilePath = `${UPLOAD_DIR}/${fileId}_encrypted.bin`;

          const finalFile = Bun.file(finalFilePath);
          const writer = finalFile.writer();

          // Prepend salt to the final file (so decryption can retrieve it)
          writer.write(salt);

          // Append each chunk sequentially
          for (let i = 0; i < totalChunks; i++) {
            const chunkPath = `${chunkDir}/chunk_${i}`;
            const chunkFile = Bun.file(chunkPath);
            await writer.write(await chunkFile.arrayBuffer());
          }

          await writer.end();

          // Optionally store metadata
          const metadataPath = `${UPLOAD_DIR}/${fileId}_metadata.json`;
          await Bun.write(
            metadataPath,
            JSON.stringify({
              fileId,
              originalFileName,
              totalChunks,
              saltLength: salt.length,
              finalSize: (await finalFile).size,
              segmentSizes,
            })
          );

          // Cleanup: remove chunk directory and tracker
          await Bun.$`rm -rf ${chunkDir}`.quiet();
          uploads.delete(fileId);

          console.log(`Upload completed: ${originalFileName} -> ${finalFilePath}`);

          return Response.json({
            success: true,
            fileId,
            finalPath: finalFilePath,
            message: "File reassembled with salt prepended",
          });
        } catch (err) {
          console.error("Upload complete error:", err);
          return new Response("Internal server error", { status: 500 });
        }
      },
    },

    // ------------------------------------------------------------------
    // Download & decrypt endpoint
    // ------------------------------------------------------------------
    "/download": {
      async GET(req) {

        const url = new URL(req.url);
        const password = url.searchParams.get("password");
        if (!password) {
          return new Response("Missing password parameter", { status: 400 });
        }

        const fileId = await sha256(password);
        const encryptedPath = `${UPLOAD_DIR}/${fileId}_encrypted.bin`;
        const metaPath = `${UPLOAD_DIR}/${fileId}_metadata.json`;

        console.log(`searching for`, encryptedPath, metaPath)

        const encryptedFile = Bun.file(encryptedPath);
        if (!(await encryptedFile.exists())) {
          return new Response("File not found", { status: 404 });
        }

        const metaFile = Bun.file(metaPath);
        if (!(await metaFile.exists())) {
          return new Response("Metadata missing", { status: 500 });
        }

        try {
          const meta = await metaFile.json();
          const segmentSizes: number[] = []//meta.segmentSizes;
          const originalFileName = meta.originalFileName || "decrypted-file";

          // Read entire encrypted file (salt + concatenated encrypted segments)
          const encryptedData = new Uint8Array(await encryptedFile.arrayBuffer());
          if (encryptedData.length < 16) {
            return new Response("Invalid file format", { status: 500 });
          }

          const salt = encryptedData.slice(0, 16);
          const ciphertext = encryptedData.slice(16);
          const key = await deriveKey(password, salt);

          // console.log("Metadata:", meta);
          // console.log("segmentSizes length:", segmentSizes.length);
          // console.log("ciphertext length:", ciphertext.length);

          // 67108892 is our encryption chunk size which is fixed on the client side
          for (let i = 0; i < Math.floor(ciphertext.byteLength / 67108892); i++) {
            segmentSizes.push(67108892)
          }
          if (ciphertext.byteLength % 67108892 > 0) segmentSizes.push(ciphertext.byteLength % 67108892)

          // Stream decryption segment by segment
          const stream = new ReadableStream({
            async start(controller) {
              let offset = 0;
              for (const segSize of segmentSizes) {
                if (offset + segSize > ciphertext.length) {
                  controller.error(new Error("Corrupted file: segment exceeds data length"));
                  return;
                }

                const iv = ciphertext.slice(offset, offset + 12);
                const encSegment = ciphertext.slice(offset + 12, offset + segSize);
                offset += segSize;

                try {
                  const plain = await crypto.subtle.decrypt(
                    { name: "AES-GCM", iv },
                    key,
                    encSegment
                  );
                  controller.enqueue(new Uint8Array(plain));
                } catch (e) {
                  controller.error(e);
                  return;
                }
              }
              controller.close();
            },
          });

          return new Response(stream, {
            headers: {
              "Content-Type": "application/octet-stream",
              "Content-Disposition": `attachment; filename="${originalFileName}"`,
            },
          });
        } catch (err) {
          console.error("Download error:", err);
          return new Response("Decryption failed", { status: 500 });
        }
      },
    },

    // --------------------------------------------------------------------
    // Optional: endpoint to check upload status
    // --------------------------------------------------------------------
    "/upload-status/:fileId": async (req) => {
      const fileId = req.params.fileId;
      const tracker = uploads.get(fileId);
      if (!tracker) {
        return Response.json({ error: "Not found" }, { status: 404 });
      }
      return Response.json({
        totalChunks: tracker.totalChunks,
        received: tracker.receivedChunks.size,
        complete: tracker.complete,
      });
    },

  },

  development: process.env.NODE_ENV !== "production" && {
    hmr: true,
    console: true,
  },
  
  port: process.env.PORT || 3000,

});

console.log(`🚀 Server running at ${server.url}`);
