package com.cezila.hades

object HadesNative {

    init {
        System.loadLibrary("hades")
    }

    external fun selfTest(): String
}
