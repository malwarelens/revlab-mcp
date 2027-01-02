/*
 * process_network.js -- revlab-mcp bundled Frida script.
 *
 * Hooks process creation, WinINet / WinHTTP requests and DNS lookups,
 * reporting structured events via send():
 *   { api: "WinHttpOpenRequest", args: { verb: "POST", object: "/gate" },
 *     tid: 1234, backtrace: [...] }
 *
 * This is the "who does it talk to and what does it spawn" companion
 * to api_monitor.js. Every hook is best-effort: missing exports are
 * skipped silently and argument decoding is defensive.
 */

'use strict';

function safeUtf16(ptr) {
  try {
    if (ptr.isNull()) return null;
    return ptr.readUtf16String();
  } catch (e) { return '<unreadable>'; }
}

function safeUtf8(ptr) {
  try {
    if (ptr.isNull()) return null;
    return ptr.readUtf8String();
  } catch (e) { return '<unreadable>'; }
}

function emit(api, args, context) {
  var bt = [];
  try {
    bt = Thread.backtrace(context, Backtracer.ACCURATE).slice(0, 6)
      .map(DebugSymbol.fromAddress).map(function (s) { return s.toString(); });
  } catch (e) { /* backtrace is decoration only */ }
  send({ api: api, args: args || {}, tid: Process.getCurrentThreadId(),
         backtrace: bt });
}

function hook(moduleName, exportName, onEnter) {
  try {
    var addr = Module.findExportByName(moduleName, exportName);
    if (addr === null) return;
    Interceptor.attach(addr, {
      onEnter: function (args) {
        try { onEnter.call(this, args); } catch (e) { /* never break the target */ }
      }
    });
  } catch (e) { /* export not present -- skip */ }
}

/* Entry+exit variant for calls whose *result* is the correlation
 * key the behavior aggregator's network detector needs: the
 * connection handle a connect returns and the request handle a
 * request open returns, so verb/path/send timing tie to the host
 * exactly instead of by thread sequence. */
function hookCallbacks(moduleName, exportName, callbacks) {
  try {
    var addr = Module.findExportByName(moduleName, exportName);
    if (addr === null) return;
    Interceptor.attach(addr, {
      onEnter: function (args) {
        try {
          if (callbacks.onEnter) callbacks.onEnter.call(this, args);
        } catch (e) { /* never break the target */ }
      },
      onLeave: function (retval) {
        try {
          if (callbacks.onLeave) callbacks.onLeave.call(this, retval);
        } catch (e) { /* never break the target */ }
      }
    });
  } catch (e) { /* export not present -- skip */ }
}

/* Decode the sockaddr a socket connect targets (AF_INET /
 * AF_INET6); without it a connect event names no destination. */
function decodeSockaddr(ptr) {
  try {
    if (ptr.isNull()) return {};
    var family = ptr.readU16();
    var port = (ptr.add(2).readU8() << 8) | ptr.add(3).readU8();
    if (family === 2) { /* AF_INET */
      return { family: family, port: port,
               host: [4, 5, 6, 7].map(function (o) {
                 return ptr.add(o).readU8();
               }).join('.') };
    }
    if (family === 23) { /* AF_INET6 */
      var groups = [];
      for (var i = 0; i < 8; i++) {
        groups.push(((ptr.add(8 + i * 2).readU8() << 8) |
                     ptr.add(9 + i * 2).readU8()).toString(16));
      }
      return { family: family, port: port, host: groups.join(':') };
    }
    return { family: family };
  } catch (e) { return {}; }
}

/* ---- process creation ---- */
hook('kernel32.dll', 'CreateProcessW', function (args) {
  emit('CreateProcessW', { application: safeUtf16(args[0]),
                           cmdline: safeUtf16(args[1]) }, this.context);
});
hook('kernel32.dll', 'CreateProcessA', function (args) {
  emit('CreateProcessA', { application: safeUtf8(args[0]),
                           cmdline: safeUtf8(args[1]) }, this.context);
});
hook('ntdll.dll', 'NtCreateUserProcess', function () {
  emit('NtCreateUserProcess', {}, this.context);
});

/* ---- WinINet ---- */
hook('wininet.dll', 'InternetOpenW', function (args) {
  emit('InternetOpenW', { agent: safeUtf16(args[0]) }, this.context);
});
hookCallbacks('wininet.dll', 'InternetConnectW', {
  onEnter: function (args) {
    this.host = safeUtf16(args[1]);
    this.port = args[2].toInt32();
  },
  onLeave: function (retval) {
    emit('InternetConnectW',
         { host: this.host, port: this.port,
           handle: retval.isNull() ? null : retval.toString() },
         this.context);
  }
});
hookCallbacks('wininet.dll', 'HttpOpenRequestW', {
  onEnter: function (args) {
    this.connectHandle = args[0].toString();
    this.verb = safeUtf16(args[1]);
    this.object = safeUtf16(args[2]);
  },
  onLeave: function (retval) {
    emit('HttpOpenRequestW',
         { connect_handle: this.connectHandle, verb: this.verb,
           object: this.object,
           request_handle: retval.isNull() ? null : retval.toString() },
         this.context);
  }
});
hook('wininet.dll', 'HttpSendRequestW', function (args) {
  emit('HttpSendRequestW', { request_handle: args[0].toString(),
                             headers_len: args[2].toInt32(),
                             body_len: args[4].toInt32() }, this.context);
});
hook('wininet.dll', 'InternetOpenUrlW', function (args) {
  emit('InternetOpenUrlW', { url: safeUtf16(args[1]) }, this.context);
});
hook('wininet.dll', 'InternetReadFile', function (args) {
  emit('InternetReadFile', { buffer_size: args[2].toInt32() }, this.context);
});

/* ---- WinHTTP ---- */
hook('winhttp.dll', 'WinHttpOpen', function (args) {
  emit('WinHttpOpen', { agent: safeUtf16(args[0]) }, this.context);
});
hookCallbacks('winhttp.dll', 'WinHttpConnect', {
  onEnter: function (args) {
    this.host = safeUtf16(args[1]);
    this.port = args[2].toInt32();
  },
  onLeave: function (retval) {
    emit('WinHttpConnect',
         { host: this.host, port: this.port,
           handle: retval.isNull() ? null : retval.toString() },
         this.context);
  }
});
hookCallbacks('winhttp.dll', 'WinHttpOpenRequest', {
  onEnter: function (args) {
    this.connectHandle = args[0].toString();
    this.verb = safeUtf16(args[1]);
    this.object = safeUtf16(args[2]);
  },
  onLeave: function (retval) {
    emit('WinHttpOpenRequest',
         { connect_handle: this.connectHandle, verb: this.verb,
           object: this.object,
           request_handle: retval.isNull() ? null : retval.toString() },
         this.context);
  }
});
hook('winhttp.dll', 'WinHttpSendRequest', function (args) {
  emit('WinHttpSendRequest', { request_handle: args[0].toString(),
                               body_len: args[4].toInt32(),
                               total_len: args[5].toInt32() }, this.context);
});
hook('ws2_32.dll', 'connect', function (args) {
  var dest = decodeSockaddr(args[1]);
  emit('connect', { socket: args[0].toString(), host: dest.host || null,
                    port: dest.port || null,
                    family: dest.family || null }, this.context);
});
hook('winhttp.dll', 'WinHttpReadData', function (args) {
  emit('WinHttpReadData', { buffer_size: args[2].toInt32() }, this.context);
});

/* ---- DNS ---- */
hook('ws2_32.dll', 'getaddrinfo', function (args) {
  emit('getaddrinfo', { node: safeUtf8(args[0]),
                        service: safeUtf8(args[1]) }, this.context);
});
hook('ws2_32.dll', 'GetAddrInfoW', function (args) {
  emit('GetAddrInfoW', { node: safeUtf16(args[0]),
                         service: safeUtf16(args[1]) }, this.context);
});
hook('dnsapi.dll', 'DnsQuery_W', function (args) {
  emit('DnsQuery_W', { name: safeUtf16(args[0]),
                       type: args[1].toInt32() }, this.context);
});
hook('dnsapi.dll', 'DnsQuery_A', function (args) {
  emit('DnsQuery_A', { name: safeUtf8(args[0]),
                       type: args[1].toInt32() }, this.context);
});

send({ api: '__script_loaded__', args: { script: 'process_network.js' } });
