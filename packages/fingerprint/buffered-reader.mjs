/**
 * 基于 FIFO Buffer[] 队列的 Socket 精确字节流读取器。
 * 根治 SOCKS5 粘包/半包与 HTTP CONNECT 响应拆包丢字节问题。
 */

/**
 * 在不丢弃多余字节的前提下，精确按长度或边界读取 Socket 数据流。
 */
export class BufferedSocketReader {
  /**
   * @param {import('node:net').Socket | import('node:tls').TLSSocket} socket
   */
  constructor(socket) {
    if (!socket || typeof socket.on !== 'function') {
      throw new TypeError('BufferedSocketReader requires a valid socket')
    }
    this._socket = socket
    /** @type {Buffer[]} */
    this._chunks = []
    this._totalLength = 0
    this._ended = false
    /** @type {Error | null} */
    this._error = null
    this._detached = false
    /**
     * @type {{
     *   check: () => Buffer | null,
     *   resolve: (buf: Buffer) => void,
     *   reject: (err: Error) => void,
     *   timer: ReturnType<typeof setTimeout> | null,
     * } | null}
     */
    this._waiter = null

    this._onData = (chunk) => {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)
      if (buf.length === 0) return
      this._chunks.push(buf)
      this._totalLength += buf.length
      this._tryFulfill()
    }

    this._onError = (err) => {
      this._error = err instanceof Error ? err : new Error(String(err))
      this._ended = true
      this._tryFulfill()
    }

    this._onEnd = () => {
      this._ended = true
      this._tryFulfill()
    }

    this._onClose = () => {
      this._ended = true
      this._tryFulfill()
    }

    socket.on('data', this._onData)
    socket.on('error', this._onError)
    socket.on('end', this._onEnd)
    socket.on('close', this._onClose)
  }

  /** @returns {number} */
  get bufferedLength() {
    return this._totalLength
  }

  /** @returns {boolean} */
  get detached() {
    return this._detached
  }

  /**
   * 从 FIFO 队列头部精确切出 n 字节，完整保留多余字节。
   * @param {number} n
   * @returns {Buffer}
   */
  _consume(n) {
    if (n === 0) return Buffer.alloc(0)
    const first = this._chunks[0]
    if (first && first.length === n) {
      this._chunks.shift()
      this._totalLength -= n
      return first
    }
    if (first && first.length > n) {
      const out = first.subarray(0, n)
      this._chunks[0] = first.subarray(n)
      this._totalLength -= n
      return out
    }

    const out = Buffer.allocUnsafe(n)
    let offset = 0
    while (offset < n) {
      const head = this._chunks[0]
      const needed = n - offset
      if (head.length <= needed) {
        head.copy(out, offset)
        offset += head.length
        this._chunks.shift()
      } else {
        head.copy(out, offset, 0, needed)
        this._chunks[0] = head.subarray(needed)
        offset += needed
      }
    }
    this._totalLength -= n
    return out
  }

  /**
   * 将当前全部缓冲区块合并为单个 Buffer（保留队列完整性）。
   * @returns {Buffer}
   */
  _coalesce() {
    if (this._chunks.length === 0) return Buffer.alloc(0)
    if (this._chunks.length === 1) return this._chunks[0]
    const merged = Buffer.concat(this._chunks, this._totalLength)
    this._chunks = [merged]
    return merged
  }

  _clearWaiter() {
    const waiter = this._waiter
    this._waiter = null
    if (waiter?.timer) clearTimeout(waiter.timer)
    return waiter
  }

  _tryFulfill() {
    if (!this._waiter) return
    try {
      const result = this._waiter.check()
      if (result !== null) {
        const waiter = this._clearWaiter()
        waiter?.resolve(result)
        return
      }
    } catch (err) {
      const waiter = this._clearWaiter()
      waiter?.reject(err instanceof Error ? err : new Error(String(err)))
      return
    }

    if (this._error) {
      const waiter = this._clearWaiter()
      waiter?.reject(this._error)
    } else if (this._ended) {
      const waiter = this._clearWaiter()
      waiter?.reject(new Error('Socket closed unexpectedly before enough data was received'))
    }
  }

  /**
   * 精确读取 n 字节，保留任何多余字节在内部 FIFO 队列中。
   * @param {number} n
   * @param {number} [timeoutMs]
   * @returns {Promise<Buffer>}
   */
  readExact(n, timeoutMs) {
    if (!Number.isInteger(n) || n < 0) {
      return Promise.reject(new RangeError(`readExact requires a non-negative integer, got ${n}`))
    }
    if (this._detached) {
      return Promise.reject(new Error('BufferedSocketReader has already been detached'))
    }
    if (this._waiter) {
      return Promise.reject(new Error('Concurrent reads on BufferedSocketReader are not supported'))
    }
    if (n === 0) return Promise.resolve(Buffer.alloc(0))
    if (this._totalLength >= n) {
      return Promise.resolve(this._consume(n))
    }
    if (this._error) return Promise.reject(this._error)
    if (this._ended) {
      return Promise.reject(
        new Error(`Unexpected EOF: wanted ${n} bytes, only ${this._totalLength} available`),
      )
    }

    return new Promise((resolve, reject) => {
      const timer =
        typeof timeoutMs === 'number' && Number.isFinite(timeoutMs) && timeoutMs > 0
          ? setTimeout(() => {
              const waiter = this._clearWaiter()
              waiter?.reject(new Error(`Socket readExact(${n}) timed out after ${timeoutMs}ms`))
            }, timeoutMs)
          : null
      if (timer && typeof timer.unref === 'function') timer.unref()

      this._waiter = {
        check: () => (this._totalLength >= n ? this._consume(n) : null),
        resolve,
        reject,
        timer,
      }
      this._tryFulfill()
    })
  }

  /**
   * 读取直到遇到 delimiterBuf（返回包含 delimiterBuf 在内的前缀），并保留边界后所有余量。
   * @param {Buffer | string} delimiterBuf
   * @param {number} [maxBytes=65536]
   * @param {number} [timeoutMs]
   * @returns {Promise<Buffer>}
   */
  readUntil(delimiterBuf, maxBytes = 65536, timeoutMs) {
    const delimiter = Buffer.isBuffer(delimiterBuf) ? delimiterBuf : Buffer.from(String(delimiterBuf))
    if (delimiter.length === 0) {
      return Promise.reject(new RangeError('readUntil delimiter must not be empty'))
    }
    if (!Number.isInteger(maxBytes) || maxBytes < delimiter.length) {
      return Promise.reject(new RangeError(`Invalid maxBytes: ${maxBytes}`))
    }
    if (this._detached) {
      return Promise.reject(new Error('BufferedSocketReader has already been detached'))
    }
    if (this._waiter) {
      return Promise.reject(new Error('Concurrent reads on BufferedSocketReader are not supported'))
    }

    const checkDelimiter = () => {
      if (this._totalLength < delimiter.length) {
        return null
      }
      const merged = this._coalesce()
      const idx = merged.indexOf(delimiter)
      if (idx >= 0) {
        const end = idx + delimiter.length
        if (end > maxBytes) {
          throw new Error(`Delimiter exceeded maxBytes limit (${maxBytes})`)
        }
        return this._consume(end)
      }
      if (this._totalLength >= maxBytes) {
        throw new Error(`Delimiter not found within maxBytes limit (${maxBytes})`)
      }
      return null
    }

    try {
      const immediate = checkDelimiter()
      if (immediate !== null) return Promise.resolve(immediate)
    } catch (err) {
      return Promise.reject(err)
    }

    if (this._error) return Promise.reject(this._error)
    if (this._ended) {
      return Promise.reject(new Error('Unexpected EOF before delimiter was found'))
    }

    return new Promise((resolve, reject) => {
      const timer =
        typeof timeoutMs === 'number' && Number.isFinite(timeoutMs) && timeoutMs > 0
          ? setTimeout(() => {
              const waiter = this._clearWaiter()
              waiter?.reject(new Error(`Socket readUntil timed out after ${timeoutMs}ms`))
            }, timeoutMs)
          : null
      if (timer && typeof timer.unref === 'function') timer.unref()

      this._waiter = {
        check: checkDelimiter,
        resolve,
        reject,
        timer,
      }
      this._tryFulfill()
    })
  }

  /**
   * 解绑所有 socket 监听并返回完整合并后的剩余字节（绝不丢字节）。
   * @returns {Buffer}
   */
  detach() {
    if (!this._detached) {
      this._detached = true
      this._socket.off('data', this._onData)
      this._socket.off('error', this._onError)
      this._socket.off('end', this._onEnd)
      this._socket.off('close', this._onClose)
      const waiter = this._clearWaiter()
      waiter?.reject(new Error('BufferedSocketReader detached while read was pending'))
    }
    if (this._chunks.length === 0) return Buffer.alloc(0)
    const residue =
      this._chunks.length === 1 ? this._chunks[0] : Buffer.concat(this._chunks, this._totalLength)
    this._chunks = []
    this._totalLength = 0
    return residue
  }
}
