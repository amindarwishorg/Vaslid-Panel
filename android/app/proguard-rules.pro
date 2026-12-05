# gomobile bindings (engine AAR): JNI looks these up by name
-keep class go.** { *; }
-keep class com.vaslid.engine.** { *; }
-keepclassmembers class * implements com.vaslid.engine.Platform { *; }
