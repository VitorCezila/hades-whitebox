package com.cezila.hades

/**
 * An opaque reference to a key inside a [Hades] engine (docs/design.md §6, docs/android.md §8).
 *
 * The key itself never leaves native memory, and there it exists only under the domain encoding.
 * This class holds a native slot ref and its owning [Hades], nothing else. It has no getter, no
 * content-based `equals`, no serialization, and a `toString` without contents. The only way a key
 * leaves the domain is wrapped ([Hades.wrap], [Hades.export]).
 *
 * [close] zeroizes the native slot. Closing twice, or after the owning [Hades] was closed, does
 * nothing. Like [Hades], a handle is used from the thread that created its [Hades] only.
 */
class KeyHandle internal constructor(private val ref: Int, private val owner: Hades) : AutoCloseable {
    private var closed = false

    /** The native ref, for [Hades] only: throws [HadesException.BadHandle] if closed or foreign. */
    internal fun refFor(hades: Hades): Int {
        if (owner !== hades) throw HadesException.BadHandle("handle belongs to another Hades instance")
        if (closed) throw HadesException.BadHandle("handle is closed")
        return ref
    }

    override fun close() {
        if (closed) return
        owner.release(ref)
        closed = true
    }

    override fun toString(): String = "KeyHandle(closed=$closed)"
}
