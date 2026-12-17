// Only idempotent analytics reads may be replayed.
export async function analyticsRequest<T>(url: string, signal: AbortSignal): Promise<T> {
  for (let attempt = 0; ; attempt++) {
    signal.throwIfAborted()
    const timeout = AbortSignal.timeout(25000)
    let response: Response | undefined
    try {
      response = await fetch(url, { cache: 'no-store', signal: AbortSignal.any([signal, timeout]) })
      if (response.ok) return await response.json() as T
      throw new Error(String(response.status))
    } catch (error) {
      const transient = response && !response.ok
        ? [502, 503, 504].includes(response.status)
        : timeout.aborted || error instanceof TypeError
      if (signal.aborted || !transient || attempt >= 1) throw error
      await response?.body?.cancel().catch(() => {})
      await new Promise(resolve => setTimeout(resolve, 900 + Math.random() * 400))
    }
  }
}
