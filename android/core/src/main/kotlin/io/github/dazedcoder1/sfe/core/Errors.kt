package io.github.dazedcoder1.sfe.core

/** Every error the format core raises. Messages are written for the person using the app. */
sealed class SfeException(message: String, cause: Throwable? = null) : Exception(message, cause)

class InvalidFileFormatException(message: String) : SfeException(message)

class UnsupportedVersionException(message: String) : SfeException(message)

class WrongPasswordException(message: String = "The password is incorrect for this file.") : SfeException(message)

class CorruptedFileException(message: String, cause: Throwable? = null) : SfeException(message, cause)

class CancelledException : SfeException("Cancelled.")

class NotEnoughMemoryException(neededMiB: Long) : SfeException(
    "This file was made with a key setting that needs about $neededMiB MiB of memory, " +
        "more than this phone lets the app use. Open it on a computer instead.",
)
