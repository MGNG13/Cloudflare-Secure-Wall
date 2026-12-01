// In-process pub/sub used to push freshly archived Cloudflare events to the browser (SSE).
const { EventEmitter } = require('node:events');

const bus = new EventEmitter();
bus.setMaxListeners(50);

module.exports = bus;
