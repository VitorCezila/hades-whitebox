package com.cezila.hades.it

import android.content.Context
import com.cezila.hades.Hades

/**
 * The root bundle of this build (docs/product.md §4), shipped by the plugin's exampleSecrets()
 * build as the app asset `hades/root-<abi>.hdsb` (TEST-ONLY example secrets).
 */
internal fun rootBundle(context: Context): ByteArray =
    context.assets.open("hades/root-${Hades.abi}.hdsb").use { it.readBytes() }
