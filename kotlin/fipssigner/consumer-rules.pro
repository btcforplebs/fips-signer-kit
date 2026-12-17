# JNI: the engine calls back into nothing, but its native methods must keep their names.
-keep class com.btcforplebs.fipssigner.engine.EngineNative { native <methods>; }
