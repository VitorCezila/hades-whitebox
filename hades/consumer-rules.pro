# libhades.so binds its natives with RegisterNatives by class and method name (jni/hades_jni.c), and
# throws the HadesException subclasses by name: keep both for consumers running R8.
-keep class com.cezila.hades.HadesNative { native <methods>; }
-keep class com.cezila.hades.HadesException$* { <init>(java.lang.String); }
