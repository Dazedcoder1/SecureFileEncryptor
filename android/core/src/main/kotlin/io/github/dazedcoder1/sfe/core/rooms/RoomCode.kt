package io.github.dazedcoder1.sfe.core.rooms

import java.security.SecureRandom

/**
 * Room codes look like "7-guitar-orbit": the room number the relay knows, then
 * two words that only the two devices know. The whole code is the password for
 * the key exchange. Same rules as web/src/rooms/code.js; see docs/ROOMS.md.
 */
object RoomCode {
    /** One word per byte value, the same list as docs/room-words.txt. */
    val WORDS: List<String> = listOf(
        "acorn", "actor", "agent", "alarm", "album", "amber", "anchor", "angle", "apple", "apron", "arcade", "arrow",
        "aspen", "atlas", "attic", "autumn", "bacon", "badge", "bagel", "baker", "bamboo", "banjo", "barrel",
        "basil", "beach", "beacon", "beaver", "berry", "bicycle", "bishop", "blanket", "blossom", "bonsai", "border",
        "bottle", "branch", "bread", "bridge", "bronze", "brush", "bubble", "bucket", "buffalo", "bugle", "button",
        "cabin", "cactus", "camel", "camera", "candle", "canoe", "canyon", "carbon", "carpet", "castle", "cedar",
        "cello", "chalk", "cherry", "chess", "chimney", "cider", "circus", "clover", "cobalt", "cocoa", "comet",
        "copper", "coral", "cotton", "cowboy", "crayon", "cricket", "crystal", "cupcake", "curtain", "cycle",
        "daisy", "delta", "denim", "desert", "diamond", "dolphin", "donkey", "dragon", "drum", "eagle", "easel",
        "echo", "eclipse", "elbow", "ember", "engine", "falcon", "feather", "ferry", "fiddle", "flute", "forest",
        "fossil", "fountain", "fox", "galaxy", "garden", "garlic", "gecko", "ginger", "glacier", "globe", "goblet",
        "goose", "granite", "grape", "guitar", "hammer", "harbor", "harvest", "hazel", "helmet", "heron", "honey",
        "hornet", "iceberg", "igloo", "island", "ivory", "jacket", "jaguar", "jasmine", "jelly", "jigsaw", "jungle",
        "kayak", "kettle", "kitten", "koala", "ladder", "lagoon", "lantern", "laptop", "lemon", "lilac", "lizard",
        "lobster", "locket", "lotus", "magnet", "mango", "maple", "marble", "meadow", "melon", "meteor", "mint",
        "mirror", "mitten", "monkey", "mosaic", "muffin", "nectar", "needle", "nickel", "noodle", "nugget", "oasis",
        "ocean", "olive", "onion", "orbit", "orchid", "otter", "oyster", "paddle", "palace", "panda", "paper",
        "parrot", "peach", "pebble", "pencil", "pepper", "piano", "pickle", "pigeon", "pillow", "planet", "plum",
        "pocket", "pony", "potato", "prism", "puffin", "pumpkin", "puppy", "puzzle", "quartz", "quilt", "rabbit",
        "radar", "radio", "raisin", "raven", "ribbon", "river", "robin", "rocket", "saddle", "salmon", "sandal",
        "satin", "scarf", "shadow", "shell", "silver", "skate", "sketch", "sled", "socket", "spider", "spoon",
        "sprout", "squash", "stable", "summit", "sunset", "swan", "tablet", "teapot", "temple", "tiger", "timber",
        "tomato", "topaz", "tractor", "trumpet", "tulip", "tundra", "tunnel", "turtle", "umbrella", "valley",
        "velvet", "violin", "volcano", "waffle", "wagon", "walnut", "walrus", "whistle", "willow", "window",
        "wizard", "yacht", "yogurt", "zebra", "zipper",
    )

    private val index = WORDS.withIndex().associate { (i, w) -> w to i }
    private val random = SecureRandom()
    private val nameplateRe = Regex("^[1-9][0-9]{0,3}$")

    /** Room numbers to try in order: short ones first, longer when those are busy. */
    fun nameplateFor(attempt: Int): String {
        val (lo, hi) = when {
            attempt < 4 -> 1 to 99
            attempt < 8 -> 100 to 999
            else -> 1000 to 9999
        }
        return (lo + random.nextInt(hi - lo + 1)).toString()
    }

    fun make(nameplate: String): String = "$nameplate-${WORDS[random.nextInt(256)]}-${WORDS[random.nextInt(256)]}"

    /** Tidy what someone typed: case, spaces, dashes. */
    fun normalize(text: String): String =
        text.trim().lowercase()
            .replace(Regex("[\\s_.,\u2013\u2014]+"), "-")
            .replace(Regex("-+"), "-")
            .trim('-')

    sealed class Parsed {
        data class Ok(val code: String, val nameplate: String) : Parsed()
        data class Problem(val message: String) : Parsed()
    }

    fun parse(text: String): Parsed {
        val code = normalize(text)
        val parts = code.split('-')
        if (parts.size != 3 || !nameplateRe.matches(parts[0])) {
            return Parsed.Problem("A room code is a number and two words, like 7-guitar-orbit.")
        }
        val unknown = parts.drop(1).firstOrNull { it !in index }
        if (unknown != null) return Parsed.Problem("\"$unknown\" isn't one of the code words. Check the spelling.")
        return Parsed.Ok(code, parts[0])
    }

    fun completions(prefix: String, limit: Int = 5): List<String> {
        val p = prefix.lowercase()
        if (p.isEmpty()) return emptyList()
        return WORDS.filter { it.startsWith(p) }.take(limit)
    }
}
