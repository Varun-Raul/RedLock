import { mkdir, readFile } from 'node:fs/promises'

// Both connectors give the same interface, and the SQL is the same PostgreSQL:
//   query(sql, params) -> rows     transaction(async query => ...)     close()
async function embedded(dir) {
  const { PGlite } = await import('@electric-sql/pglite')
  if (dir) await mkdir(dir, { recursive: true })
  const db = await PGlite.create(dir)
  const using = client => async (sql, params) => (await client.query(sql, params)).rows
  return {
    query: using(db),
    transaction: work => db.transaction(tx => work(using(tx))),
    exec: sql => db.exec(sql),
    close: () => db.close()
  }
}

async function server(url) {
  const { default: pg } = await import('pg')
  const pool = new pg.Pool({ connectionString: url })
  const using = client => async (sql, params) => (await client.query(sql, params)).rows
  return {
    query: using(pool),
    async transaction(work) {
      const client = await pool.connect()
      try {
        await client.query('BEGIN')
        const result = await work(using(client))
        await client.query('COMMIT')
        return result
      } catch (error) {
        await client.query('ROLLBACK').catch(() => {})
        throw error
      } finally {
        client.release()
      }
    },
    exec: sql => pool.query(sql),
    close: () => pool.end()
  }
}

// databaseUrl: a PostgreSQL server. databaseDir: embedded and kept on disk. Neither: in memory, for tests.
export async function openDatabase({ databaseUrl, databaseDir } = {}) {
  const db = databaseUrl ? await server(databaseUrl) : await embedded(databaseDir)
  await db.exec(await readFile(new URL('schema.sql', import.meta.url), 'utf8'))
  return db
}
