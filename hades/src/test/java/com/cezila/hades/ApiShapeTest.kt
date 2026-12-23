package com.cezila.hades

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.lang.reflect.Modifier

/**
 * docs/android.md §10 row 3.7, JVM side: reflection over the public API. CLAUDE.md §2 "KeyHandle is
 * opaque": no method returns key bytes, no serialization, no contents in toString.
 *
 * No native library is loaded here; KeyHandle and Hades are built by reflection around a fake ref.
 */
class ApiShapeTest {
    private val publicTypes: List<Class<*>> = listOf(
        Hades::class.java, KeyHandle::class.java, AesGcm::class.java, AesGcmSealed::class.java,
        Scope::class.java, HadesException::class.java, DeviceBinding::class.java, DeviceBacking::class.java,
    ) + HadesException::class.java.declaredClasses

    /**
     * The only public methods that may return a ByteArray: wrapped blobs, data, IVs, and the public
     * package ID (6.3: the library's own and the one in a bundle's public header; never key material).
     */
    private val byteArrayWhitelist = setOf(
        "Hades.export", "Hades.wrap", "Hades.decrypt",
        "Hades.getPackageId", "Hades.bundlePackageId",
        "AesGcm.getIv", "AesGcm.getAad",
        "AesGcmSealed.getIv", "AesGcmSealed.getCiphertext", "AesGcmSealed.toByteArray",
    )

    @Test
    fun noPublicMethodReturnsBytesOutsideTheWhitelist() {
        val found = publicTypes.flatMap { c ->
            c.declaredMethods
                .filter { Modifier.isPublic(it.modifiers) || Modifier.isProtected(it.modifiers) }
                .filter { it.returnType == ByteArray::class.java }
                .map { "${c.simpleName}.${it.name}" }
        }.toSet()
        assertEquals("ByteArray-returning methods", byteArrayWhitelist, found)
    }

    @Test
    fun keyHandleExposesNothing() {
        val c = KeyHandle::class.java
        // No method of any visibility returns bytes, and no field holds them.
        assertTrue(c.declaredMethods.none { it.returnType == ByteArray::class.java })
        assertTrue(c.declaredFields.none { it.type == ByteArray::class.java })
        // No public field, and no public getter of the ref. Kotlin `internal` members compile to
        // public methods with a mangled name ("refFor$<module>"); they are module-private in Kotlin
        // and return a slot ref, never key bytes.
        assertTrue(c.fields.isEmpty())
        val publicInts = c.declaredMethods.filter {
            Modifier.isPublic(it.modifiers) && !it.name.contains('$') &&
                (it.returnType == Int::class.javaPrimitiveType || it.returnType == Long::class.javaPrimitiveType)
        }
        assertTrue("public int/long methods: $publicInts", publicInts.isEmpty())
        // Identity semantics only.
        assertEquals(Any::class.java, c.getMethod("equals", Any::class.java).declaringClass)
        assertEquals(Any::class.java, c.getMethod("hashCode").declaringClass)
        // Hades holds no bytes either, nor does a DeviceBinding (no device secret on the heap).
        assertTrue(Hades::class.java.declaredFields.none { it.type == ByteArray::class.java })
        assertTrue(DeviceBinding::class.java.declaredFields.none { it.type == ByteArray::class.java })
        assertTrue(DeviceBinding::class.java.declaredMethods.none { it.returnType == ByteArray::class.java })
    }

    @Test
    fun notSerializableOrParcelable() {
        val parcelable = Class.forName("android.os.Parcelable")
        for (c in listOf(Hades::class.java, KeyHandle::class.java, AesGcm::class.java, AesGcmSealed::class.java,
                         DeviceBinding::class.java)) {
            assertFalse("${c.simpleName} is Serializable", java.io.Serializable::class.java.isAssignableFrom(c))
            assertFalse("${c.simpleName} is Parcelable", parcelable.isAssignableFrom(c))
        }
    }

    @Test
    fun toStringHoldsNoContents() {
        val ref = 0x5A5A5A5A
        val hades = Hades::class.java.getDeclaredConstructor(Int::class.javaPrimitiveType)
            .apply { isAccessible = true }.newInstance(0x3C3C3C3C)
        val handle = KeyHandle(ref, hades)
        val s = handle.toString()
        assertEquals("KeyHandle(closed=false)", s)
        for (v in listOf(ref, 0x3C3C3C3C)) {
            assertFalse(s.contains(v.toString()))
            assertFalse(s.contains(Integer.toHexString(v), ignoreCase = true))
        }
        assertEquals("Hades(closed=false)", hades.toString())
    }

    @Test
    fun foreignHandleIsRejectedBeforeAnyNativeCall() {
        val ctor = Hades::class.java.getDeclaredConstructor(Int::class.javaPrimitiveType).apply { isAccessible = true }
        val a = ctor.newInstance(1)
        val b = ctor.newInstance(2)
        val h = KeyHandle(7, a)
        try {
            h.refFor(b)
            throw AssertionError("a foreign handle was accepted")
        } catch (e: HadesException.BadHandle) {
            assertEquals("handle belongs to another Hades instance", e.message)
        }
        assertEquals(7, h.refFor(a))
    }
}
