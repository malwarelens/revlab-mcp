/*
 * memory_write_monitor.js -- revlab-mcp bundled Frida script.
 *
 * Memory-write / protection monitoring for the auto-unpacking loop
 * (docs/ROADMAP.md item 2, milestone 1): hooks the allocation,
 * write and protect APIs a packer uses to stage the unpacked image,
 * reporting structured events via send():
 *   { api: "VirtualProtect",
 *     args: { address: "0x...", size: 4096, new_protection: 32 },
 *     tid: 1234, backtrace: [...] }
 *
 * unpack.detect_write_execute_transitions() (the
 * frida_unpack_transitions tool) turns this stream into
 * write->execute transitions with candidate OEPs. Cross-process
 * calls carry target_handle so the detector can ignore addresses
 * that belong to another process. Direct in-process copies
 * (memcpy and friends) are deliberately not hooked -- the volume
 * would drown the signal -- so the classic VirtualAlloc(RW) ->
 * copy -> VirtualProtect(RX) shape is detected from the alloc +
 * protect pair instead.
 *
 * Every hook is best-effort: missing exports are skipped silently,
 * argument decoding is defensive, and only successful calls emit.
 */

'use strict';

function emit(api, args, context) {
  var bt = [];
  try {
    bt = Thread.backtrace(context, Backtracer.ACCURATE).slice(0, 6)
      .map(DebugSymbol.fromAddress).map(function (s) { return s.toString(); });
  } catch (e) { /* backtrace is decoration only */ }
  send({ api: api, args: args || {}, tid: Process.getCurrentThreadId(),
         backtrace: bt });
}

function hook(moduleName, exportName, callbacks) {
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

function readPtr(ptr) {
  try { return ptr.readPointer(); } catch (e) { return null; }
}

function readSize(ptr) {
  try {
    return Process.pointerSize === 8
      ? ptr.readU64().toNumber() : ptr.readU32();
  } catch (e) { return null; }
}

/* ---- allocation ---- */
hook('kernel32.dll', 'VirtualAlloc', {
  onEnter: function (args) {
    this.size = args[1].toInt32();
    this.protection = args[3].toInt32();
  },
  onLeave: function (retval) {
    if (retval.isNull()) return;
    emit('VirtualAlloc', { address: retval.toString(), size: this.size,
                           protection: this.protection }, this.context);
  }
});
hook('kernel32.dll', 'VirtualAllocEx', {
  onEnter: function (args) {
    this.handle = args[0].toString();
    this.size = args[2].toInt32();
    this.protection = args[4].toInt32();
  },
  onLeave: function (retval) {
    if (retval.isNull()) return;
    emit('VirtualAllocEx', { address: retval.toString(), size: this.size,
                             protection: this.protection,
                             target_handle: this.handle }, this.context);
  }
});
hook('ntdll.dll', 'NtAllocateVirtualMemory', {
  onEnter: function (args) {
    this.handle = args[0].toString();
    this.basePtr = args[1];
    this.sizePtr = args[3];
    this.protection = args[5].toInt32();
  },
  onLeave: function (retval) {
    if (retval.toInt32() < 0) return; /* NTSTATUS error */
    var base = readPtr(this.basePtr);
    var size = readSize(this.sizePtr);
    if (base === null || base.isNull() || size === null) return;
    emit('NtAllocateVirtualMemory',
         { address: base.toString(), size: size,
           protection: this.protection, target_handle: this.handle },
         this.context);
  }
});

/* ---- writes ---- */
hook('kernel32.dll', 'WriteProcessMemory', {
  onEnter: function (args) {
    this.handle = args[0].toString();
    this.address = args[1].toString();
    this.size = args[3].toInt32();
  },
  onLeave: function (retval) {
    if (retval.toInt32() === 0) return; /* BOOL FALSE */
    emit('WriteProcessMemory',
         { address: this.address, size: this.size,
           target_handle: this.handle }, this.context);
  }
});
hook('ntdll.dll', 'NtWriteVirtualMemory', {
  onEnter: function (args) {
    this.handle = args[0].toString();
    this.address = args[1].toString();
    this.size = args[3].toInt32();
  },
  onLeave: function (retval) {
    if (retval.toInt32() < 0) return;
    emit('NtWriteVirtualMemory',
         { address: this.address, size: this.size,
           target_handle: this.handle }, this.context);
  }
});

/* ---- protection changes ---- */
hook('kernel32.dll', 'VirtualProtect', {
  onEnter: function (args) {
    this.address = args[0].toString();
    this.size = args[1].toInt32();
    this.protection = args[2].toInt32();
  },
  onLeave: function (retval) {
    if (retval.toInt32() === 0) return;
    emit('VirtualProtect',
         { address: this.address, size: this.size,
           new_protection: this.protection }, this.context);
  }
});
hook('kernel32.dll', 'VirtualProtectEx', {
  onEnter: function (args) {
    this.handle = args[0].toString();
    this.address = args[1].toString();
    this.size = args[2].toInt32();
    this.protection = args[3].toInt32();
  },
  onLeave: function (retval) {
    if (retval.toInt32() === 0) return;
    emit('VirtualProtectEx',
         { address: this.address, size: this.size,
           new_protection: this.protection,
           target_handle: this.handle }, this.context);
  }
});
hook('ntdll.dll', 'NtProtectVirtualMemory', {
  onEnter: function (args) {
    this.handle = args[0].toString();
    this.basePtr = args[1];
    this.sizePtr = args[2];
    this.protection = args[3].toInt32();
  },
  onLeave: function (retval) {
    if (retval.toInt32() < 0) return;
    var base = readPtr(this.basePtr);
    var size = readSize(this.sizePtr);
    if (base === null || base.isNull() || size === null) return;
    emit('NtProtectVirtualMemory',
         { address: base.toString(), size: size,
           new_protection: this.protection,
           target_handle: this.handle }, this.context);
  }
});

send({ api: '__script_loaded__', args: { script: 'memory_write_monitor.js' } });
