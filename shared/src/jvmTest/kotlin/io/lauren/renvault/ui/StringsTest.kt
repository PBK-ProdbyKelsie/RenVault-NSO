package io.lauren.renvault.ui

import io.lauren.renvault.lib.RvStrings
import kotlinx.coroutines.runBlocking
import org.jetbrains.compose.resources.ExperimentalResourceApi
import org.jetbrains.compose.resources.getSystemResourceEnvironment
import java.lang.reflect.Method
import kotlin.test.Test
import kotlin.test.assertEquals

class StringsTest {
    @OptIn(ExperimentalResourceApi::class)
    @Test
    fun everyTextIsLoaded() {
        val strings = runBlocking { loadStrings(getSystemResourceEnvironment()) }
        val blank = RvStrings::class.java.methods
            .filter { it.returnType == String::class.java }
            .mapNotNull { method -> method.samples()?.let { method to it } }
            .filter { (method, samples) -> (method.invoke(strings, *samples) as String).isEmpty() }
            .map { (method, _) -> method.name }
            .sorted()
        assertEquals(emptyList(), blank)
    }

    private fun Method.samples(): Array<Any>? = parameterTypes.map { type ->
        when (type) {
            String::class.java -> "x"
            Int::class.javaPrimitiveType -> 1
            else -> return null
        }
    }.toTypedArray()
}
