import { serveStatic } from 'hono/bun'
import { app } from './api/index.ts'

// Local Bun development server entrypoint.
// Vercel deploys api/index.ts directly on Node.js and serves public/ from its CDN.
app.get('/', async (c) => {
  const html = await Bun.file('./public/index.html').text()
  return c.html(html)
})

app.use('/*', serveStatic({ root: './public' }))

export default app
