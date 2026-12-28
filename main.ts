import { Hono } from 'hono'
import { serveStatic } from 'hono/bun'
import { Redis } from '@upstash/redis'
import { logger } from 'hono/logger'
import { cors } from 'hono/cors'
import { S3Client } from 'bun'

const app = new Hono()

// Lazy Upstash Redis client so missing env vars don't crash the module at startup
let _redis: Redis | null = null
function getRedis(): Redis {
  if (!_redis) {
    const url = process.env.UPSTASH_REDIS_REST_URL?.trim()
    const token = process.env.UPSTASH_REDIS_REST_TOKEN?.trim()
    if (!url || !token) {
      throw new Error(
        'Missing UPSTASH_REDIS_REST_URL or UPSTASH_REDIS_REST_TOKEN environment variables'
      )
    }
    _redis = new Redis({ url, token })
  }
  return _redis
}

// Lazy Backblaze B2 S3-compatible client (zero extra dependencies via Bun's native S3Client).
// Initializing lazily ensures /api/projects, /api/schedule, and /api/chat still work
// even if Backblaze B2 env vars are missing or misconfigured.
let _b2: S3Client | null = null
function getB2(): S3Client {
  if (!_b2) {
    const accessKeyId = process.env.B2_ACCESS_KEY_ID?.trim()
    const secretAccessKey = process.env.B2_SECRET_ACCESS_KEY?.trim()
    const bucket = process.env.B2_BUCKET_NAME?.trim()
    let endpoint = process.env.B2_ENDPOINT?.trim()
    const region = process.env.B2_REGION?.trim() || 'us-west-004'

    if (!accessKeyId || !secretAccessKey || !bucket || !endpoint) {
      throw new Error(
        'Missing Backblaze B2 environment variables (B2_ACCESS_KEY_ID, B2_SECRET_ACCESS_KEY, B2_BUCKET_NAME, B2_ENDPOINT)'
      )
    }

    if (!/^https?:\/\//i.test(endpoint)) {
      endpoint = `https://${endpoint}`
    }

    _b2 = new S3Client({
      accessKeyId,
      secretAccessKey,
      bucket,
      endpoint,
      region,
    })
  }
  return _b2
}

app.use(logger())
app.use('/api/*', cors())

// Global error handler: return structured JSON errors instead of opaque 500s
app.onError((err, c) => {
  console.error('API Error:', err)
  return c.json(
    { ok: false, error: err instanceof Error ? err.message : 'Internal Server Error' },
    500
  )
})

// Serve frontend (used in local Bun dev; Vercel serves public/ from its CDN)
app.get('/', async (c) => {
  const html = await Bun.file('./public/index.html').text()
  return c.html(html)
})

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

// --- Schedule API ---
app.get('/api/schedule', async (c) => {
  const projectId = c.req.query('projectId') || 'global'
  const data = await getRedis().get(`schedule:${projectId}`)
  return c.json({ content: data || '' })
})

const handleScheduleSave = async (c: any) => {
  const projectId = c.req.query('projectId') || 'global'
  const body = await c.req.json()
  await getRedis().set(`schedule:${projectId}`, body?.content ?? '')
  return c.json({ ok: true })
}
app.post('/api/schedule', handleScheduleSave)
app.put('/api/schedule', handleScheduleSave)

// --- Backblaze B2 File API ---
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

// 1. Generate a short-lived presigned PUT URL so the browser uploads directly to Backblaze B2
app.post('/api/files/presign', async (c) => {
  try {
    const body = await c.req.json()
    const { fileName, fileType, nodeId, projectId } = body

    if (!fileName || !nodeId || !projectId) {
      return c.json({ ok: false, error: 'Missing fileName, nodeId, or projectId' }, 400)
    }

    const fileId = `f_${Date.now()}_${Math.random().toString(36).slice(2, 9)}`
    const safeName = sanitizeFileName(fileName)
    const key = `projects/${sanitizeFileName(projectId)}/${sanitizeFileName(nodeId)}/${fileId}_${safeName}`

    // Signed locally (zero network round-trip)
    // Do NOT pass `acl` because Backblaze B2 does not support object-level ACLs.
    const uploadUrl = getB2().file(key).presign({
      method: 'PUT',
      expiresIn: 900, // 15 minutes
    })

    return c.json({
      ok: true,
      fileId,
      key,
      uploadUrl,
      fileType: fileType || 'application/octet-stream',
    })
  } catch (error) {
    console.error('Presign error:', error)
    return c.json(
      { ok: false, error: error instanceof Error ? error.message : 'Failed to create upload URL' },
      500
    )
  }
})

// 2. Confirm upload and persist metadata in Redis (plus post attachment message to chat)
app.post('/api/files', async (c) => {
  try {
    const body = await c.req.json()
    const { fileId, key, fileName, fileSize, fileType, nodeId, projectId, sender } = body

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

    const url = getB2().file(key).presign({ method: 'GET', expiresIn: 3600 })

    return c.json({
      ok: true,
      file: { ...metadata, url },
      message: chatMessage,
    })
  } catch (error) {
    console.error('Save file metadata error:', error)
    return c.json(
      { ok: false, error: error instanceof Error ? error.message : 'Failed to save file metadata' },
      500
    )
  }
})

// 3. List files for a branch/node with fresh presigned GET URLs
app.get('/api/files/:nodeId', async (c) => {
  const nodeId = c.req.param('nodeId')
  if (!nodeId) return c.json({ ok: false, error: 'Missing nodeId' }, 400)

  const rawFiles = await getRedis().lrange(`files:${nodeId}`, 0, 200)
  const b2 = getB2()
  const files = parseRedisList<FileMetadata>(rawFiles).reverse().map((f) => ({
    ...f,
    url: b2.file(f.key).presign({ method: 'GET', expiresIn: 3600 }),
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

  const url = getB2().file(target.key).presign({
    method: 'GET',
    expiresIn: 3600, // 1 hour
  })

  return c.json({
    ok: true,
    url,
    fileName: target.fileName,
    fileType: target.fileType,
  })
})

// 5. Delete a file from Backblaze B2, Redis metadata, and its chat message
app.delete('/api/files/:nodeId/:fileId', async (c) => {
  try {
    const nodeId = c.req.param('nodeId')
    const fileId = c.req.param('fileId')

    if (!nodeId || !fileId) {
      return c.json({ ok: false, error: 'Missing nodeId or fileId' }, 400)
    }

    const redis = getRedis()
    const rawFiles = await redis.lrange(`files:${nodeId}`, 0, -1)
    const files = parseRedisList<FileMetadata>(rawFiles)
    const target = files.find((f) => f.fileId === fileId)

    if (!target) {
      return c.json({ ok: false, error: 'File not found' }, 404)
    }

    // Delete object from Backblaze B2
    await getB2().file(target.key).delete()

    // Remove matching entry from files:{nodeId}
    const remainingFiles = files.filter((f) => f.fileId !== fileId)
    await redis.del(`files:${nodeId}`)
    if (remainingFiles.length > 0) {
      await redis.rpush(
        `files:${nodeId}`,
        ...remainingFiles.map((f) => JSON.stringify(f))
      )
    }

    // Remove matching file message from chat:{nodeId}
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
  } catch (error) {
    console.error('Delete file error:', error)
    return c.json(
      { ok: false, error: error instanceof Error ? error.message : 'Delete failed' },
      500
    )
  }
})

// API Catch-All: ensure JSON errors instead of falling through to static HTML
app.all('/api/*', (c) => {
  return c.json({ ok: false, error: 'API route or method not found' }, 405)
})

// Serve static files (CSS, JS, images)
app.use('/*', serveStatic({ root: './public' }))

export default app
