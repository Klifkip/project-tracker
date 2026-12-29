import { Hono } from 'hono'
import { logger } from 'hono/logger'
import { cors } from 'hono/cors'
import { Redis } from '@upstash/redis'
import crypto from 'node:crypto'

export const app = new Hono()

// --- Environment helpers ---
function getEnv(name: string): string | undefined {
  const val = process.env[name]
  return typeof val === 'string' && val.trim().length > 0 ? val.trim() : undefined
}

// Lazy Upstash Redis client so missing env vars never crash module startup
let _redis: Redis | null = null
function getRedis(): Redis {
  if (!_redis) {
    const url = getEnv('UPSTASH_REDIS_REST_URL')
    const token = getEnv('UPSTASH_REDIS_REST_TOKEN')
    if (!url || !token) {
      throw new Error(
        'Missing UPSTASH_REDIS_REST_URL or UPSTASH_REDIS_REST_TOKEN in Vercel Environment Variables'
      )
    }
    _redis = new Redis({ url, token })
  }
  return _redis
}

// --- Zero-dependency AWS SigV4 presigner for Backblaze B2 (works on Node.js & Bun) ---
interface B2Config {
  accessKeyId: string
  secretAccessKey: string
  bucket: string
  host: string
  region: string
}

function getB2Config(): B2Config {
  const accessKeyId = getEnv('B2_ACCESS_KEY_ID')
  const secretAccessKey = getEnv('B2_SECRET_ACCESS_KEY')
  const bucket = getEnv('B2_BUCKET_NAME')
  let rawEndpoint = getEnv('B2_ENDPOINT')

  if (!accessKeyId || !secretAccessKey || !bucket || !rawEndpoint) {
    throw new Error(
      'Missing Backblaze B2 environment variables (B2_ACCESS_KEY_ID, B2_SECRET_ACCESS_KEY, B2_BUCKET_NAME, B2_ENDPOINT)'
    )
  }

  if (!/^https?:\/\//i.test(rawEndpoint)) {
    rawEndpoint = `https://${rawEndpoint}`
  }

  const host = new URL(rawEndpoint).host
  const regionMatch = host.match(/s3\.([a-z0-9-]+)\.backblazeb2\.com/i)
  const region = getEnv('B2_REGION') || (regionMatch?.[1] ?? 'us-west-004')

  return { accessKeyId, secretAccessKey, bucket, host, region }
}

function rfc3986Encode(str: string): string {
  return encodeURIComponent(str).replace(
    /[!'()*]/g,
    (ch) => '%' + ch.charCodeAt(0).toString(16).toUpperCase()
  )
}

function hmacSha256(key: Buffer | string, data: string): Buffer {
  return crypto.createHmac('sha256', key).update(data, 'utf8').digest()
}

function sha256Hex(data: string): string {
  return crypto.createHash('sha256').update(data, 'utf8').digest('hex')
}

function presignB2Url(
  method: 'GET' | 'PUT' | 'POST' | 'DELETE',
  key: string,
  expiresIn = 3600,
  extraQuery: Record<string, string> = {}
): string {
  const cfg = getB2Config()
  const now = new Date()
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, '') // YYYYMMDDTHHMMSSZ
  const dateStamp = amzDate.slice(0, 8) // YYYYMMDD

  const credentialScope = `${dateStamp}/${cfg.region}/s3/aws4_request`
  const canonicalUri =
    '/' +
    [cfg.bucket, ...key.split('/').filter(Boolean)]
      .map(rfc3986Encode)
      .join('/')

  const queryParams: [string, string][] = [
    ['X-Amz-Algorithm', 'AWS4-HMAC-SHA256'],
    ['X-Amz-Credential', `${cfg.accessKeyId}/${credentialScope}`],
    ['X-Amz-Date', amzDate],
    ['X-Amz-Expires', String(expiresIn)],
    ['X-Amz-SignedHeaders', 'host'],
    ...Object.entries(extraQuery),
  ]

  // AWS SigV4 requires strict ASCII/code-point ordering (not localeCompare, which sorts lowercase before uppercase)
  const canonicalQueryString = queryParams
    .map(([k, v]) => [rfc3986Encode(k), rfc3986Encode(v)] as [string, string])
    .sort(([a, av], [b, bv]) => {
      if (a !== b) return a < b ? -1 : 1
      if (av !== bv) return av < bv ? -1 : 1
      return 0
    })
    .map(([k, v]) => `${k}=${v}`)
    .join('&')

  const canonicalHeaders = `host:${cfg.host}\n`
  const signedHeaders = 'host'
  const canonicalRequest = [
    method,
    canonicalUri,
    canonicalQueryString,
    canonicalHeaders,
    signedHeaders,
    'UNSIGNED-PAYLOAD',
  ].join('\n')

  const stringToSign = [
    'AWS4-HMAC-SHA256',
    amzDate,
    credentialScope,
    sha256Hex(canonicalRequest),
  ].join('\n')

  const kDate = hmacSha256('AWS4' + cfg.secretAccessKey, dateStamp)
  const kRegion = hmacSha256(kDate, cfg.region)
  const kService = hmacSha256(kRegion, 's3')
  const kSigning = hmacSha256(kService, 'aws4_request')
  const signature = crypto
    .createHmac('sha256', kSigning)
    .update(stringToSign, 'utf8')
    .digest('hex')

  return `https://${cfg.host}${canonicalUri}?${canonicalQueryString}&X-Amz-Signature=${signature}`
}

function escapeXml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;')
}

function buildFileKey(projectId: string, nodeId: string, fileName: string) {
  const fileId = `f_${Date.now()}_${Math.random().toString(36).slice(2, 9)}`
  const safeName = sanitizeFileName(fileName)
  const key = `projects/${sanitizeFileName(projectId)}/${sanitizeFileName(nodeId)}/${fileId}_${safeName}`
  return { fileId, key }
}

async function deleteB2Object(key: string): Promise<void> {
  const url = presignB2Url('DELETE', key, 300)
  const res = await fetch(url, { method: 'DELETE' })
  // 204 No Content and 404 Not Found are both safe outcomes for delete
  if (!res.ok && res.status !== 404) {
    const body = await res.text().catch(() => '')
    throw new Error(`Backblaze B2 delete failed (${res.status}): ${body}`)
  }
}


// --- Email Notifications (Resend REST API, zero dependencies) ---
function getAlertRecipients(): string[] {
  const raw = getEnv('ALERT_TO_EMAIL')
  if (!raw) return []
  return raw
    .split(',')
    .map((e) => e.trim())
    .filter(Boolean)
}

function isEmailConfigured(): boolean {
  return Boolean(getEnv('RESEND_API_KEY') && getAlertRecipients().length > 0)
}

function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return '0 B'
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`
}

function formatScheduleForEmail(rawContent: string): string {
  try {
    const parsed = JSON.parse(rawContent)
    if (parsed && typeof parsed === 'object' && ('info' in parsed || 'schedule' in parsed)) {
      const info = (parsed.info || {}) as Record<string, string>
      const lines: string[] = []
      if (info.jobNumber) lines.push(`Job #: ${info.jobNumber}`)
      if (info.customerName) lines.push(`Customer: ${info.customerName}`)
      if (info.stockLength) lines.push(`Stock Length: ${info.stockLength}`)
      if (info.spec) lines.push(`Grade / Spec: ${info.spec}`)
      if (info.drawingRef) lines.push(`Drawing Ref: ${info.drawingRef}`)
      if (info.notes) lines.push(`Notes: ${info.notes}`)
      const sched = String(parsed.schedule || '').trim()
      if (sched) {
        if (lines.length > 0) lines.push('')
        lines.push('Submittal Schedule:')
        lines.push(sched)
      }
      return lines.join('
')
    }
  } catch {
    // Plain-text legacy schedule format
  }
  return rawContent.trim()
}

function hasMeaningfulScheduleData(rawContent: string): boolean {
  const trimmed = rawContent.trim()
  if (!trimmed) return false
  return formatScheduleForEmail(trimmed).trim().length > 0
}

async function notifyEmail(subject: string, text: string): Promise<boolean> {
  const apiKey = getEnv('RESEND_API_KEY')
  const to = getAlertRecipients()
  if (!apiKey || to.length === 0) return false

  try {
    const res = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${apiKey}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        from: getEnv('ALERT_FROM_EMAIL') || 'Project Tracker <onboarding@resend.dev>',
        to,
        subject,
        text,
      }),
    })
    if (!res.ok) {
      const errBody = await res.text().catch(() => '')
      console.error(`Resend email failed (${res.status}):`, errBody)
      return false
    }
    return true
  } catch (err) {
    console.error('Resend email error:', err)
    return false
  }
}

// --- Middleware & Error Handling ---
app.use(logger())
app.use('/api/*', cors())

app.onError((err, c) => {
  console.error('API Error:', err)
  return c.json(
    {
      ok: false,
      error: err instanceof Error ? err.message : 'Internal Server Error',
    },
    500
  )
})

// --- Diagnostic Health Check ---
app.get('/api/health', async (c) => {
  const redisConfigured = Boolean(
    getEnv('UPSTASH_REDIS_REST_URL') && getEnv('UPSTASH_REDIS_REST_TOKEN')
  )
  const b2Configured = Boolean(
    getEnv('B2_ACCESS_KEY_ID') &&
      getEnv('B2_SECRET_ACCESS_KEY') &&
      getEnv('B2_BUCKET_NAME') &&
      getEnv('B2_ENDPOINT')
  )

  let redisStatus: string = redisConfigured ? 'configured' : 'missing_env'
  if (redisConfigured) {
    try {
      const pong = await getRedis().ping()
      redisStatus = `ok (${pong})`
    } catch (err) {
      redisStatus = `error: ${err instanceof Error ? err.message : String(err)}`
    }
  }

  return c.json({
    ok: redisStatus.startsWith('ok'),
    runtime: process.versions.bun ? `bun ${process.versions.bun}` : `node ${process.version}`,
    redisConfigured,
    redisStatus,
    b2Configured,
    deletePinCustom: Boolean(getEnv('DELETE_PIN')),
    emailAlertsConfigured: isEmailConfigured(),
  })
})

// --- Helpers ---
interface FileMetadata {
  fileId: string
  key: string
  fileName: string
  fileSize: number
  fileType: string
  nodeId: string
  projectId: string
  timestamp: number
}

function sanitizeFileName(name: string): string {
  return name.replace(/[^a-zA-Z0-9._-]/g, '_')
}

function makeMessageId(): string {
  return `m_${Date.now()}_${Math.random().toString(36).slice(2, 9)}`
}

function isLeadRole(sender: unknown): boolean {
  const normalized = String(sender || '').trim().toUpperCase()
  return normalized === 'TL' || normalized === 'PM'
}

function getDeletePin(): string {
  const envPin = getEnv('DELETE_PIN')
  if (envPin && /^\d{3}$/.test(envPin)) return envPin
  return '123'
}

function verifyDeleteAuth(sender: unknown, pin: unknown): { ok: true } | { ok: false; status: 400 | 401 | 403; error: string } {
  if (!isLeadRole(sender)) {
    return { ok: false, status: 403, error: 'Only TL and PM can delete messages' }
  }
  const supplied = String(pin ?? '').trim()
  if (!/^\d{3}$/.test(supplied)) {
    return { ok: false, status: 400, error: 'PIN must be a 3-digit number' }
  }
  const expected = getDeletePin()
  const a = Buffer.from(supplied, 'utf8')
  const b = Buffer.from(expected, 'utf8')
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return { ok: false, status: 401, error: 'Incorrect 3-digit PIN' }
  }
  return { ok: true }
}

function parseRedisList<T>(items: unknown[]): T[] {
  return items.map((item) => {
    if (typeof item !== 'string') return item as T
    try {
      return JSON.parse(item) as T
    } catch {
      return item as unknown as T
    }
  })
}

// --- Project API ---
app.get('/api/projects', async (c) => {
  const projects = await getRedis().get('project-tracker:projects')
  return c.json({ projects: projects || [] })
})

const handleProjectSave = async (c: any) => {
  const body = await c.req.json()
  if (!Array.isArray(body?.projects)) {
    return c.json({ ok: false, error: 'Missing or invalid projects array' }, 400)
  }
  await getRedis().set('project-tracker:projects', body.projects)
  return c.json({ ok: true })
}
app.post('/api/projects', handleProjectSave)
app.put('/api/projects', handleProjectSave)

// --- Chat API ---
app.get('/api/chat', async (c) => {
  const nodeId = c.req.query('nodeId')
  if (!nodeId) return c.json({ ok: false, error: 'Missing nodeId' }, 400)

  const messages = await getRedis().lrange(`chat:${nodeId}`, 0, 200)
  const parsedMessages = parseRedisList<Record<string, any>>(messages)

  return c.json({ ok: true, messages: parsedMessages.reverse() })
})

const handleChatSave = async (c: any) => {
  const nodeId = c.req.query('nodeId')
  const body = await c.req.json()

  if (!nodeId || !body?.text) {
    return c.json({ ok: false, error: 'Missing nodeId or text' }, 400)
  }

  const msg: Record<string, any> = {
    id: makeMessageId(),
    text: body.text,
    sender: body.sender || 'Anonymous',
    timestamp: Date.now(),
  }

  if (body.type === 'file' && body.fileId) {
    msg.type = 'file'
    msg.fileId = body.fileId
    msg.fileName = body.fileName || 'Attachment'
    msg.fileSize = body.fileSize || 0
    msg.fileType = body.fileType || 'application/octet-stream'
  }

  await getRedis().lpush(`chat:${nodeId}`, JSON.stringify(msg))
  return c.json({ ok: true, message: msg })
}
app.post('/api/chat', handleChatSave)
app.put('/api/chat', handleChatSave)

app.delete('/api/chat', async (c) => {
  const body = await c.req.json().catch(() => ({}))
  const nodeId = c.req.query('nodeId') || body?.nodeId
  const messageId = body?.messageId
  const timestamp = body?.timestamp
  const fileId = body?.fileId
  const text = body?.text
  const sender = body?.sender ?? c.req.header('x-sender')
  const pin = body?.pin ?? c.req.header('x-delete-pin')

  if (!nodeId) {
    return c.json({ ok: false, error: 'Missing nodeId' }, 400)
  }

  const auth = verifyDeleteAuth(sender, pin)
  if (!auth.ok) {
    return c.json({ ok: false, error: auth.error }, auth.status)
  }

  const redis = getRedis()
  const rawMessages = await redis.lrange(`chat:${nodeId}`, 0, -1)
  const messages = parseRedisList<Record<string, any>>(rawMessages)

  const matchIdx = messages.findIndex((m) => {
    if (messageId && m.id === messageId) return true
    if (fileId && m.fileId === fileId) return true
    if (
      !messageId &&
      timestamp !== undefined &&
      Number(m.timestamp) === Number(timestamp) &&
      (text === undefined || String(m.text ?? '') === String(text))
    ) {
      return true
    }
    return false
  })

  if (matchIdx === -1) {
    return c.json({ ok: false, error: 'Message not found' }, 404)
  }

  const target = messages[matchIdx]

  // If the deleted chat message has a Backblaze B2 attachment, delete the file too
  if (target?.fileId) {
    const rawFiles = await redis.lrange(`files:${nodeId}`, 0, -1)
    const files = parseRedisList<FileMetadata>(rawFiles)
    const targetFile = files.find((f) => f.fileId === target.fileId)
    if (targetFile) {
      await deleteB2Object(targetFile.key)
      const remainingFiles = files.filter((f) => f.fileId !== target.fileId)
      await redis.del(`files:${nodeId}`)
      if (remainingFiles.length > 0) {
        await redis.rpush(
          `files:${nodeId}`,
          ...remainingFiles.map((f) => JSON.stringify(f))
        )
      }
    }
  }

  const remainingMessages = messages.filter((_, i) => i !== matchIdx)
  await redis.del(`chat:${nodeId}`)
  if (remainingMessages.length > 0) {
    await redis.rpush(
      `chat:${nodeId}`,
      ...remainingMessages.map((m) => JSON.stringify(m))
    )
  }

  return c.json({
    ok: true,
    deletedMessageId: target?.id || null,
    deletedFileId: target?.fileId || null,
  })
})

// --- Schedule API ---
app.get('/api/schedule', async (c) => {
  const projectId = c.req.query('projectId') || 'global'
  const data = await getRedis().get(`schedule:${projectId}`)
  return c.json({ content: data || '' })
})

const handleScheduleSave = async (c: any) => {
  const projectId = c.req.query('projectId') || 'global'
  const body = await c.req.json()
  const nextContent = String(body?.content ?? '')
  const redis = getRedis()
  const prevRaw = await redis.get<unknown>(`schedule:${projectId}`)
  const prevContent = typeof prevRaw === 'string' ? prevRaw : prevRaw ? JSON.stringify(prevRaw) : ''
  await redis.set(`schedule:${projectId}`, nextContent)

  const nextSummary = formatScheduleForEmail(nextContent)
  const prevSummary = formatScheduleForEmail(prevContent)
  if (hasMeaningfulScheduleData(nextContent) && nextSummary !== prevSummary) {
    const label = String(body?.projectName || projectId).trim()
    const actor = String(body?.actor || 'Team').trim()
    const preview = nextSummary.length > 1000 ? `${nextSummary.slice(0, 1000)}...` : nextSummary
    await notifyEmail(
      `[Project Tracker] Schedule / Info Updated — ${label}`,
      `${actor} updated project info / submittal schedule for ${label}.

${preview}`
    )
  }

  return c.json({ ok: true })
}
app.post('/api/schedule', handleScheduleSave)
app.put('/api/schedule', handleScheduleSave)

// --- Backblaze B2 File API ---

// 1. Generate a short-lived presigned PUT URL so the browser uploads directly to Backblaze B2
app.post('/api/files/presign', async (c) => {
  const body = await c.req.json()
  const { fileName, fileType, nodeId, projectId } = body || {}

  if (!fileName || !nodeId || !projectId) {
    return c.json(
      { ok: false, error: 'Missing fileName, nodeId, or projectId' },
      400
    )
  }

  const { fileId, key } = buildFileKey(projectId, nodeId, fileName)
  const uploadUrl = presignB2Url('PUT', key, 900) // 15 minutes

  return c.json({
    ok: true,
    fileId,
    key,
    uploadUrl,
    fileType: fileType || 'application/octet-stream',
  })
})

// 1b. Multipart Upload: Init (for fast parallel chunked uploads on large files)
app.post('/api/files/multipart/init', async (c) => {
  const body = await c.req.json()
  const { fileName, fileType, nodeId, projectId } = body || {}

  if (!fileName || !nodeId || !projectId) {
    return c.json(
      { ok: false, error: 'Missing fileName, nodeId, or projectId' },
      400
    )
  }

  const contentType = fileType || 'application/octet-stream'
  const { fileId, key } = buildFileKey(projectId, nodeId, fileName)
  const initUrl = presignB2Url('POST', key, 300, { uploads: '' })

  const res = await fetch(initUrl, {
    method: 'POST',
    headers: { 'Content-Type': contentType },
  })
  const xml = await res.text()
  if (!res.ok) {
    throw new Error(`Backblaze B2 multipart init failed (${res.status}): ${xml}`)
  }

  const match = xml.match(/<UploadId>([^<]+)<\/UploadId>/)
  if (!match?.[1]) {
    throw new Error('Backblaze B2 multipart init did not return an UploadId')
  }

  return c.json({
    ok: true,
    fileId,
    key,
    uploadId: match[1],
    fileType: contentType,
  })
})

// 1c. Multipart Upload: Presign chunk URLs
app.post('/api/files/multipart/sign-parts', async (c) => {
  const body = await c.req.json()
  const { key, uploadId, partNumbers } = body || {}

  if (!key || !uploadId || !Array.isArray(partNumbers) || partNumbers.length === 0) {
    return c.json(
      { ok: false, error: 'Missing key, uploadId, or partNumbers' },
      400
    )
  }

  const urls = partNumbers.map((partNumber: number) => ({
    partNumber: Number(partNumber),
    url: presignB2Url('PUT', key, 3600, {
      partNumber: String(partNumber),
      uploadId: String(uploadId),
    }),
  }))

  return c.json({ ok: true, urls })
})

// 1d. Multipart Upload: Complete and assemble chunks on B2
app.post('/api/files/multipart/complete', async (c) => {
  const body = await c.req.json()
  const { key, uploadId, parts } = body || {}

  if (!key || !uploadId || !Array.isArray(parts) || parts.length === 0) {
    return c.json(
      { ok: false, error: 'Missing key, uploadId, or parts' },
      400
    )
  }

  const sortedParts = [...parts].sort(
    (a: { partNumber: number }, b: { partNumber: number }) =>
      Number(a.partNumber) - Number(b.partNumber)
  )

  const partsXml = sortedParts
    .map(
      (p: { partNumber: number; etag: string }) =>
        `<Part><PartNumber>${Number(p.partNumber)}</PartNumber><ETag>${escapeXml(String(p.etag))}</ETag></Part>`
    )
    .join('')
  const xmlBody = `<CompleteMultipartUpload>${partsXml}</CompleteMultipartUpload>`

  const completeUrl = presignB2Url('POST', key, 300, {
    uploadId: String(uploadId),
  })
  const res = await fetch(completeUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/xml' },
    body: xmlBody,
  })
  const text = await res.text()
  if (!res.ok || text.includes('<Error>')) {
    throw new Error(`Backblaze B2 multipart complete failed (${res.status}): ${text}`)
  }

  return c.json({ ok: true })
})

// 1e. Multipart Upload: Abort incomplete upload to avoid orphaned chunks
app.post('/api/files/multipart/abort', async (c) => {
  const body = await c.req.json()
  const { key, uploadId } = body || {}

  if (!key || !uploadId) {
    return c.json({ ok: false, error: 'Missing key or uploadId' }, 400)
  }

  const abortUrl = presignB2Url('DELETE', key, 300, {
    uploadId: String(uploadId),
  })
  const res = await fetch(abortUrl, { method: 'DELETE' })
  if (!res.ok && res.status !== 404) {
    const text = await res.text().catch(() => '')
    throw new Error(`Backblaze B2 multipart abort failed (${res.status}): ${text}`)
  }

  return c.json({ ok: true })
})

// 2. Confirm upload and persist metadata in Redis (plus post attachment message to chat)
app.post('/api/files', async (c) => {
  const body = await c.req.json()
  const { fileId, key, fileName, fileSize, fileType, nodeId, projectId, sender } =
    body || {}

  if (!fileId || !key || !fileName || !nodeId || !projectId) {
    return c.json({ ok: false, error: 'Missing required file metadata' }, 400)
  }

  const metadata: FileMetadata = {
    fileId,
    key,
    fileName,
    fileSize: Number(fileSize) || 0,
    fileType: fileType || 'application/octet-stream',
    nodeId,
    projectId,
    timestamp: Date.now(),
  }

  const chatMessage = {
    id: makeMessageId(),
    type: 'file',
    fileId,
    fileName,
    fileSize: metadata.fileSize,
    fileType: metadata.fileType,
    text: fileName,
    sender: sender || 'Anonymous',
    timestamp: metadata.timestamp,
  }

  const redis = getRedis()
  await Promise.all([
    redis.lpush(`files:${nodeId}`, JSON.stringify(metadata)),
    redis.lpush(`chat:${nodeId}`, JSON.stringify(chatMessage)),
  ])

  const url = presignB2Url('GET', key, 3600)

  await notifyEmail(
    `[Project Tracker] Submittal Uploaded — ${fileName}`,
    `${chatMessage.sender} uploaded a new file.

File: ${fileName} (${formatBytes(metadata.fileSize)})
Project ID: ${projectId}
Node ID: ${nodeId}`
  )

  return c.json({
    ok: true,
    file: { ...metadata, url },
    message: chatMessage,
  })
})

// 3. List files for a branch/node with fresh presigned GET URLs
app.get('/api/files/:nodeId', async (c) => {
  const nodeId = c.req.param('nodeId')
  if (!nodeId) return c.json({ ok: false, error: 'Missing nodeId' }, 400)

  const rawFiles = await getRedis().lrange(`files:${nodeId}`, 0, 200)
  const files = parseRedisList<FileMetadata>(rawFiles)
    .reverse()
    .map((f) => ({
      ...f,
      url: presignB2Url('GET', f.key, 3600),
    }))

  return c.json({ ok: true, files })
})

// 4. Get a fresh presigned GET URL for a single file (never goes stale in chat history)
app.get('/api/files/:nodeId/:fileId/url', async (c) => {
  const nodeId = c.req.param('nodeId')
  const fileId = c.req.param('fileId')

  const rawFiles = await getRedis().lrange(`files:${nodeId}`, 0, 200)
  const files = parseRedisList<FileMetadata>(rawFiles)
  const target = files.find((f) => f.fileId === fileId)

  if (!target) {
    return c.json({ ok: false, error: 'File not found' }, 404)
  }

  const url = presignB2Url('GET', target.key, 3600)

  return c.json({
    ok: true,
    url,
    fileName: target.fileName,
    fileType: target.fileType,
  })
})

// 5. Delete a file from Backblaze B2, Redis metadata, and its chat message
app.delete('/api/files/:nodeId/:fileId', async (c) => {
  const nodeId = c.req.param('nodeId')
  const fileId = c.req.param('fileId')
  const body = await c.req.json().catch(() => ({}))
  const sender = body?.sender ?? c.req.header('x-sender') ?? c.req.query('sender')
  const pin = body?.pin ?? c.req.header('x-delete-pin') ?? c.req.query('pin')

  if (!nodeId || !fileId) {
    return c.json({ ok: false, error: 'Missing nodeId or fileId' }, 400)
  }

  const auth = verifyDeleteAuth(sender, pin)
  if (!auth.ok) {
    return c.json({ ok: false, error: auth.error }, auth.status)
  }

  const redis = getRedis()
  const rawFiles = await redis.lrange(`files:${nodeId}`, 0, -1)
  const files = parseRedisList<FileMetadata>(rawFiles)
  const target = files.find((f) => f.fileId === fileId)

  if (!target) {
    return c.json({ ok: false, error: 'File not found' }, 404)
  }

  await deleteB2Object(target.key)

  const remainingFiles = files.filter((f) => f.fileId !== fileId)
  await redis.del(`files:${nodeId}`)
  if (remainingFiles.length > 0) {
    await redis.rpush(
      `files:${nodeId}`,
      ...remainingFiles.map((f) => JSON.stringify(f))
    )
  }

  const rawMessages = await redis.lrange(`chat:${nodeId}`, 0, -1)
  const messages = parseRedisList<Record<string, any>>(rawMessages)
  const remainingMessages = messages.filter((m) => m.fileId !== fileId)
  if (remainingMessages.length !== messages.length) {
    await redis.del(`chat:${nodeId}`)
    if (remainingMessages.length > 0) {
      await redis.rpush(
        `chat:${nodeId}`,
        ...remainingMessages.map((m) => JSON.stringify(m))
      )
    }
  }

  return c.json({ ok: true, deletedFileId: fileId })
})

// --- Escalation Email Alert API ---
app.post('/api/notify/escalate', async (c) => {
  const body = await c.req.json().catch(() => ({}))
  const projectName = String(body?.projectName || body?.projectId || 'Project').trim()
  const actor = String(body?.actor || 'Team').trim()
  const reason = String(body?.reason || '').trim()

  const sent = await notifyEmail(
    `[URGENT] Project Escalated — ${projectName}`,
    `${actor} escalated ${projectName} for urgent review.${reason ? `

Note: ${reason}` : ''}`
  )

  return c.json({ ok: true, emailed: sent })
})

// API Catch-All: ensure JSON errors instead of falling through to static HTML
app.all('/api/*', (c) => {
  return c.json({ ok: false, error: 'API route or method not found' }, 405)
})

export default app
