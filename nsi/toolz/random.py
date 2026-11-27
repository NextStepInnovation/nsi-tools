import random as random
import string
import logging
from typing import Sequence

from .common import pipe, curry, merge

__all__ = [
    # random
    'random_pw', 'sample', 'random_sentence', 'random_str', 'random_user',
    'random_str_word_set',
]

# ----------------------------------------------------------------------
#
# Random content creation functions
#
# ----------------------------------------------------------------------

@curry
def random_str(width=8, *, rng=random, population: Sequence = string.ascii_letters, 
               exclude_chars: Sequence[str] = (),
               exclude_words: Sequence[str] = (), try_index=0, max_tries=100):
    """Generates a random string of length ``width`` (curried).

    Args:
        width: Length of the generated string. Defaults to 8.
        rng: Random generator exposing ``.choice()``. Defaults to ``random``.
        population: Allowed candidate character sequence. Defaults to
            ``string.ascii_letters``.
        exclude_chars: Characters removed from ``population`` before sampling.
            Defaults to ``()``.
        exclude_words: Disallowed output strings that trigger a retry. Defaults
            to ``()``.
        try_index: Current retry attempt counter. Defaults to 0.
        max_tries: Maximum retry limit before raising ``RecursionError``.
            Defaults to 100.

    Returns:
        A randomly generated string of length ``width``.

    Raises:
        RecursionError: If ``try_index + 1 == max_tries`` while retrying
            excluded words.

    Examples:
        >>> s = random_str(6, rng=random.Random(0), exclude_chars='aeiou')
        >>> (len(s), any(c in 'aeiou' for c in s))
        (6, False)
    """
    if try_index + 1 == max_tries:
        raise RecursionError(
            f'Could not find a suitable random word with population: {population}'
            f' and exclude_words: {exclude_words}'
        )
    clean_pop = pipe(set(population) - set(exclude_chars), sorted, tuple)
    r_str = ''.join(rng.choice(clean_pop) for _ in range(width))
    if exclude_words and (r_str in exclude_words):
        return random_str(
            width, rng=rng, population=population,
            exclude_chars=exclude_chars, exclude_words=exclude_words,
            try_index = try_index + 1, max_tries=max_tries,
        )
    return r_str

_tracked_str_word_sets = {}
@curry
def random_str_word_set(set_name: str, width: int, **random_str_kw):
    """Generates a random string excluding tracked words for ``set_name``.

    Looks up ``(set_name, width)`` in ``_tracked_str_word_sets`` and passes
    any existing word list as ``exclude_words`` to ``random_str``.

    Args:
        set_name: Identifier key for the tracked word set.
        width: Length of the generated word.
        **random_str_kw: Additional keyword arguments forwarded to
            ``random_str``.

    Returns:
        A randomly generated string of length ``width``.

    Examples:
        >>> len(random_str_word_set('demo', 5, rng=random.Random(0)))
        5
    """
    exclude_words = _tracked_str_word_sets.get((set_name, width), [])
    word = random_str(width, **merge(
        random_str_kw, {'exclude_words': exclude_words}
    ))
    exclude_words.append(word)
    return word

@curry
def random_sentence(w=10, *, rng=random):
    """Generates a capitalized sentence of ``w`` random words (curried).

    Args:
        w: Number of words in the sentence. Defaults to 10.
        rng: Random generator exposing ``.randrange()`` and ``.choice()``.
            Defaults to ``random``.

    Returns:
        A capitalized, period-terminated sentence string of ``w`` words.

    Examples:
        >>> s = random_sentence(4, rng=random.Random(0))
        >>> (len(s.split()), s[0].isupper(), s.endswith('.'))
        (4, True, True)
    """
    return pipe(
        [random_str(rng.randrange(4, 10), rng=rng) for i in range(w)],
        lambda s: [s[0].capitalize()] + s[1:],
        ' '.join,
        lambda s: s + '.'
    )

@curry
def random_user(n=8, *, rng=random):
    """Generates a lowercase ASCII username string of length ``n`` (curried).

    Args:
        n: Length of the generated username. Defaults to 8.
        rng: Random generator exposing ``.choice()``. Defaults to ``random``.

    Returns:
        A random lowercase ASCII string of length ``n``.

    Examples:
        >>> u = random_user(6, rng=random.Random(0))
        >>> (len(u), u.islower())
        (6, True)
    """
    return ''.join(rng.choice(string.ascii_lowercase) for _ in range(n))

@curry
def random_pw(n=16, *, rng=random, pop=string.printable[:64]):
    """Generates a random password string of length ``n`` (curried).

    Args:
        n: Password length. Defaults to 16.
        rng: Random generator exposing ``.choice()``. Defaults to ``random``.
        pop: Candidate character population. Defaults to
            ``string.printable[:64]``.

    Returns:
        A random password string of length ``n``.

    Examples:
        >>> len(random_pw(12, rng=random.Random(0)))
        12
    """
    return ''.join(rng.choice(pop) for _ in range(n))

@curry
def sample(k, seq, *, rng=None, seed=None):
    """Samples ``k`` unique elements from ``seq`` without replacement (curried).

    Args:
        k: Number of items to sample.
        seq: Input iterable (materialized as a ``tuple``).
        rng: Optional random generator instance. Defaults to ``None``.
        seed: Optional seed used to create an isolated ``random.Random(seed)``
            when ``rng`` is ``None``. Defaults to ``None``.

    Returns:
        A ``list`` of ``k`` sampled elements from ``seq``.

    Examples:
        >>> sample(2, [1, 2, 3, 4], seed=0)
        [4, 2]
    """
    rng = rng or (random if seed is None else random.Random(seed))
    return rng.sample(tuple(seq), k)


