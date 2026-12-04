// net.Socket subclass that emits 'line' for each newline-terminated chunk of
// incoming data. Uses the same line-processing logic exported as
// `add_line_processor` so callers can choose: extend the class for new sockets,
// or wire the helper onto an existing socket they already have.

import net from 'node:net'
import { StringDecoder } from 'node:string_decoder'

/**
 * Emit 'line' on socket for each newline-terminated line it receives.
 * @param {import('node:events').EventEmitter} socket
 * @param {{ max_line_length?: number }} [opts] longer lines emit 'error'
 */
export function add_line_processor(socket, { max_line_length = 4 * 1024 * 1024 } = {}) {
  const line_regexp = /^([^\n]*\n)/
  let current_data = ''
  // decoding each chunk on its own would corrupt a UTF-8 character split across chunks
  const decoder = new StringDecoder('utf8')

  socket.on('data', (/** @type {Buffer} */ data) => {
    current_data += decoder.write(data)

    if (current_data.length > max_line_length) {
      socket.emit('error', new Error(`Line length exceeded ${max_line_length} bytes`))
      current_data = ''
      decoder.end()
      return
    }

    let results
    while ((results = line_regexp.exec(current_data))) {
      const this_line = results[1]
      current_data = current_data.slice(this_line.length)
      socket.emit('line', this_line)
    }
  })

  socket.on('end', () => {
    current_data += decoder.end()
    if (current_data.length) socket.emit('line', current_data)
    current_data = ''
  })
}

export class LineSocket extends net.Socket {
  /** @param {import('node:net').SocketConstructorOpts} [options] */
  constructor(options) {
    super(options)
    add_line_processor(this)
  }
}
