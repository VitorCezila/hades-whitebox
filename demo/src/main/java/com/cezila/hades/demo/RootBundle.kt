package com.cezila.hades.demo

import android.content.Context
import com.cezila.hades.Hades

/**
 * The root bundle of this build (docs/product.md §4). The demo ships it as an asset, written by the
 * plugin's exampleSecrets() build (`hades/root-<abi>.hdsb`); a real app fetches it from its backend
 * for [Hades.packageId] and [Hades.abi], and keeps it with its env_dom.
 */
internal fun rootBundle(context: Context): ByteArray =
    context.assets.open("hades/root-${Hades.abi}.hdsb").use { it.readBytes() }
