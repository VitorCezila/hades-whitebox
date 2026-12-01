# JNI symbol names depend on this class/method name; keep them for consumers running R8.
-keep class com.cezila.hades.HadesNative { native <methods>; }
