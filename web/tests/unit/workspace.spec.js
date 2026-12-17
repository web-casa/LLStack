import { describe, it, expect, vi, beforeEach } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'

vi.mock('../../src/api', () => ({
  api: vi.fn(),
}))

import { api } from '../../src/api'
import { useWorkspace } from '../../src/stores/workspace'

function deferred() {
  let resolve, reject
  const promise = new Promise((res, rej) => {
    resolve = res
    reject = rej
  })
  return { promise, resolve, reject }
}

describe('workspace.loadSites generation & reset concurrency guards', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.clearAllMocks()
    localStorage.clear()
  })

  it('ignores older loadSites() response if newer force refresh completes first', async () => {
    const req1 = deferred()
    const req2 = deferred()
    api.mockReturnValueOnce(req1.promise).mockReturnValueOnce(req2.promise)

    const ws = useWorkspace()
    const p1 = ws.loadSites(false)
    const p2 = ws.loadSites(true)

    req2.resolve([{ id: 'new-site', name: 'new.example' }])
    await p2
    expect(ws.sites.map((s) => s.id)).toEqual(['new-site'])
    expect(ws.loading).toBe(false)

    // Stale first request finishes late -> MUST NOT overwrite newer list!
    req1.resolve([{ id: 'old-site', name: 'old.example' }])
    await p1
    expect(ws.sites.map((s) => s.id)).toEqual(['new-site'])
  })

  it('prevents inflight loadSites() from repopulating store after reset() on logout', async () => {
    const req = deferred()
    api.mockReturnValueOnce(req.promise)

    const ws = useWorkspace()
    const p = ws.loadSites(false)
    ws.reset()
    expect(ws.sites).toEqual([])
    expect(ws.loaded).toBe(false)

    req.resolve([{ id: 'prev-tenant-site', name: 'leak.example' }])
    await p
    expect(ws.sites).toEqual([])
    expect(ws.loaded).toBe(false)
  })
})
