// Preloaded with `node --require` so a deliberately vulnerable app can only be
// reached from this machine: any listen() call without an explicit host gets
// 127.0.0.1. Juice Shop calls server.listen(port, cb) and would otherwise bind
// to every interface.
'use strict'
const net = require('net')
const origListen = net.Server.prototype.listen
net.Server.prototype.listen = function (...args) {
  if (typeof args[0] === 'number' || (typeof args[0] === 'string' && /^\d+$/.test(args[0]))) {
    if (typeof args[1] !== 'string') args.splice(1, 0, '127.0.0.1')
  } else if (args[0] && typeof args[0] === 'object' && !args[0].path && !args[0].host) {
    args[0] = { ...args[0], host: '127.0.0.1' }
  }
  return origListen.apply(this, args)
}
