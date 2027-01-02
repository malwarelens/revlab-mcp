/*
 * api_monitor.js -- revlab-mcp bundled Frida script.
 *
 * Hooks a starter set of WinAPI functions commonly seen in malware
 * behaviour monitoring and reports structured events via send():
 *   { api: "CreateFileW", args: { path: "..." }, tid: 1234, backtrace: [...] }
 *
 * Every hook is best-effort: if an export is missing on the target
 * (different Windows version / WOW64), that hook is skipped silently.
 * Argument decoding is defensive -- a bad read never kills the script.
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

function emit(api, args) {
  send({
    api: api,
    args: args || {},
    tid: Process.getCurrentThreadId(),
    backtrace: Thread.backtrace(this ? this.context : null, Backtracer.ACCURATE)
      .slice(0, 6).map(DebugSymbol.fromAddress).map(function (s) { return s.toString(); })
  });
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
 * key the behavior aggregator needs: the key handle a registry
 * open/create returns (so a later RegSetValueExW ties to its key
 * exactly, not by thread sequence) and the process handle an
 * OpenProcess returns (so injection stages tie to a pid). */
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

function readHandle(ptr) {
  try {
    if (ptr.isNull()) return null;
    var handle = ptr.readPointer();
    return handle.isNull() ? null : handle.toString();
  } catch (e) { return null; }
}

/* ---- file system ---- */
hook('kernel32.dll', 'CreateFileW', function (args) {
  emit('CreateFileW', { path: safeUtf16(args[0]), access: args[1].toString() });
});
hook('kernel32.dll', 'DeleteFileW', function (args) {
  emit('DeleteFileW', { path: safeUtf16(args[0]) });
});
hook('kernel32.dll', 'WriteFile', function (args) {
  emit('WriteFile', { handle: args[0].toString(), length: args[2].toInt32() });
});
hook('ntdll.dll', 'NtCreateFile', function (args) {
  emit('NtCreateFile', {});
});

/* ---- registry ---- */
/* LSTATUS RegCreateKeyExW(HKEY, LPCWSTR subkey, ..., PHKEY phkResult
 * at args[7], ...): emit on success with the returned key handle. */
hookCallbacks('advapi32.dll', 'RegCreateKeyExW', {
  onEnter: function (args) {
    this.subkey = safeUtf16(args[1]);
    this.phkResult = args[7];
  },
  onLeave: function (retval) {
    if (retval.toInt32() !== 0) return; /* ERROR_SUCCESS only */
    emit.call(this, 'RegCreateKeyExW',
              { subkey: this.subkey, key_handle: readHandle(this.phkResult) });
  }
});
/* LSTATUS RegOpenKeyExW(HKEY, LPCWSTR subkey, DWORD, REGSAM,
 * PHKEY phkResult at args[4]). */
hookCallbacks('advapi32.dll', 'RegOpenKeyExW', {
  onEnter: function (args) {
    this.subkey = safeUtf16(args[1]);
    this.phkResult = args[4];
  },
  onLeave: function (retval) {
    if (retval.toInt32() !== 0) return;
    emit.call(this, 'RegOpenKeyExW',
              { subkey: this.subkey, key_handle: readHandle(this.phkResult) });
  }
});
hook('advapi32.dll', 'RegSetValueExW', function (args) {
  emit('RegSetValueExW', { key_handle: args[0].toString(),
                           value_name: safeUtf16(args[1]), type: args[3].toInt32(),
                           size: args[5].toInt32() });
});
hook('advapi32.dll', 'RegDeleteValueW', function (args) {
  emit('RegDeleteValueW', { value_name: safeUtf16(args[1]) });
});

/* ---- process / injection ---- */
hook('kernel32.dll', 'VirtualAllocEx', function (args) {
  emit('VirtualAllocEx', { process: args[0].toString(), address: args[1].toString(),
                           size: args[2].toInt32(), protect: args[4].toString() });
});
hook('kernel32.dll', 'WriteProcessMemory', function (args) {
  emit('WriteProcessMemory', { process: args[0].toString(), address: args[1].toString(),
                               size: args[3].toInt32() });
});
hook('kernel32.dll', 'CreateRemoteThread', function (args) {
  emit('CreateRemoteThread', { process: args[0].toString(), start: args[3].toString(),
                               parameter: args[4].toString() });
});
hook('kernel32.dll', 'CreateProcessW', function (args) {
  emit('CreateProcessW', { application: safeUtf16(args[0]), cmdline: safeUtf16(args[1]) });
});
/* HANDLE OpenProcess(DWORD access, BOOL, DWORD pid): emit on
 * success with the returned handle so injection stages on that
 * handle resolve to this pid. */
hookCallbacks('kernel32.dll', 'OpenProcess', {
  onEnter: function (args) {
    this.access = args[0].toString();
    this.pid = args[2].toInt32();
  },
  onLeave: function (retval) {
    if (retval.isNull()) return;
    emit.call(this, 'OpenProcess',
              { access: this.access, pid: this.pid,
                handle: retval.toString() });
  }
});

/* ---- memory ---- */
hook('kernel32.dll', 'VirtualProtect', function (args) {
  emit('VirtualProtect', { address: args[0].toString(), size: args[1].toInt32(),
                           protect: args[2].toString() });
});
hook('kernel32.dll', 'LoadLibraryW', function (args) {
  emit('LoadLibraryW', { name: safeUtf16(args[0]) });
});

/* ---- networking ---- */
/* Connection/request handles are the correlation keys the behavior
 * aggregator's network detector needs: a request open names its
 * connection handle and returns a request handle, a send names its
 * request handle, so verb/path/timing tie to the host exactly
 * instead of by thread sequence. Emit on leave so the returned
 * handle is known; a null handle means the call failed, which is
 * still an observed attempt. */
hook('wininet.dll', 'InternetOpenW', function (args) {
  emit('InternetOpenW', { agent: safeUtf16(args[0]) });
});
hookCallbacks('wininet.dll', 'InternetConnectW', {
  onEnter: function (args) {
    this.host = safeUtf16(args[1]);
    this.port = args[2].toInt32();
  },
  onLeave: function (retval) {
    emit.call(this, 'InternetConnectW',
              { host: this.host, port: this.port,
                handle: retval.isNull() ? null : retval.toString() });
  }
});
hookCallbacks('wininet.dll', 'HttpOpenRequestW', {
  onEnter: function (args) {
    this.connectHandle = args[0].toString();
    this.verb = safeUtf16(args[1]);
    this.object = safeUtf16(args[2]);
  },
  onLeave: function (retval) {
    emit.call(this, 'HttpOpenRequestW',
              { connect_handle: this.connectHandle, verb: this.verb,
                object: this.object,
                request_handle: retval.isNull() ? null : retval.toString() });
  }
});
hook('wininet.dll', 'HttpSendRequestW', function (args) {
  emit('HttpSendRequestW', { request_handle: args[0].toString(),
                             headers_len: args[2].toInt32(),
                             body_len: args[4].toInt32() });
});
hook('wininet.dll', 'InternetOpenUrlW', function (args) {
  emit('InternetOpenUrlW', { url: safeUtf16(args[1]) });
});
hookCallbacks('winhttp.dll', 'WinHttpConnect', {
  onEnter: function (args) {
    this.host = safeUtf16(args[1]);
    this.port = args[2].toInt32();
  },
  onLeave: function (retval) {
    emit.call(this, 'WinHttpConnect',
              { host: this.host, port: this.port,
                handle: retval.isNull() ? null : retval.toString() });
  }
});
hookCallbacks('winhttp.dll', 'WinHttpOpenRequest', {
  onEnter: function (args) {
    this.connectHandle = args[0].toString();
    this.verb = safeUtf16(args[1]);
    this.object = safeUtf16(args[2]);
  },
  onLeave: function (retval) {
    emit.call(this, 'WinHttpOpenRequest',
              { connect_handle: this.connectHandle, verb: this.verb,
                object: this.object,
                request_handle: retval.isNull() ? null : retval.toString() });
  }
});
hook('winhttp.dll', 'WinHttpSendRequest', function (args) {
  emit('WinHttpSendRequest', { request_handle: args[0].toString(),
                               body_len: args[4].toInt32(),
                               total_len: args[5].toInt32() });
});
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
hook('ws2_32.dll', 'connect', function (args) {
  var dest = decodeSockaddr(args[1]);
  emit('connect', { socket: args[0].toString(), host: dest.host || null,
                    port: dest.port || null, family: dest.family || null });
});
hook('ws2_32.dll', 'send', function (args) {
  emit('send', { socket: args[0].toString(), length: args[2].toInt32() });
});
hook('ws2_32.dll', 'getaddrinfo', function (args) {
  emit('getaddrinfo', { node: safeUtf8(args[0]),
                        service: safeUtf8(args[1]) });
});
hook('dnsapi.dll', 'DnsQuery_W', function (args) {
  emit('DnsQuery_W', { name: safeUtf16(args[0]),
                       type: args[1].toInt32() });
});

/* ---- crypto ---- */
hook('advapi32.dll', 'CryptEncrypt', function (args) {
  emit('CryptEncrypt', { data_len: args[4].isNull() ? null : args[4].readU32() });
});
hook('bcrypt.dll', 'BCryptEncrypt', function (args) {
  emit('BCryptEncrypt', { input_len: args[2].toInt32() });
});

/* ---- anti-debug / timing ---- */
hook('kernel32.dll', 'IsDebuggerPresent', function () {
  emit('IsDebuggerPresent', {});
});
hook('kernel32.dll', 'GetTickCount', function () {
  emit('GetTickCount', {});
});

send({ api: '__script_loaded__', args: { script: 'api_monitor.js' } });
