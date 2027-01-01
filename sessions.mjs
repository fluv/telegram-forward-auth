import { DatabaseSync } from 'node:sqlite'
import { createHash, randomBytes } from 'node:crypto'

export function openSessions(path, scope, now, lifetimeSeconds) {
  const lifetimeMs = lifetimeSeconds * 1000
  const db = new DatabaseSync(path)
  db.exec(`CREATE TABLE IF NOT EXISTS sessions (
    digest TEXT PRIMARY KEY, user_id INTEGER NOT NULL, expires INTEGER NOT NULL
  ) STRICT`)
  const purge = db.prepare('DELETE FROM sessions WHERE expires <= ?')
  const insert = db.prepare('INSERT INTO sessions VALUES (?, ?, ?)')
  const lookup = db.prepare('SELECT user_id FROM sessions WHERE digest = ? AND expires > ?')
  const remove = db.prepare('DELETE FROM sessions WHERE digest = ?')
  function digest(key) {
    return createHash('sha256').update(scope).update(key).digest('hex')
  }

  // Cache membership decisions only within this process. Recheck after restart.
  const checked = new Map()
  function prune() {
    purge.run(now())
    for (const [hash, time] of checked) {
      if (time + lifetimeMs <= now()) checked.delete(hash)
    }
  }
  prune()
  const timer = setInterval(() => {
    try {
      prune()
    } catch {
      console.error('Session cleanup failed')
    }
  }, 60000).unref()
  return {
    issue(id) {
      const key = randomBytes(32).toString('base64url')
      const hash = digest(key)
      insert.run(hash, id, now() + lifetimeMs)
      checked.set(hash, now())
      return key
    },
    get(key) {
      if (!key) return
      const hash = digest(key)
      const row = lookup.get(hash, now())
      if (row) return { id: row.user_id, checked: checked.get(hash) }
    },
    confirm(key) {
      checked.set(digest(key), now())
    },
    revoke(key) {
      if (!key) return
      const hash = digest(key)
      remove.run(hash)
      checked.delete(hash)
    },
    close() {
      clearInterval(timer)
      if (db.isOpen) db.close()
    },
  }
}
