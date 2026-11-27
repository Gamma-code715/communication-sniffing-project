# How It Works — the Plain-Language Version

No code here. Just the *logic* of how the secure voice system works, and how the
attacker (the Man-In-The-Middle, or **MITM**) tries to beat it. Think of it as three
people in a room: **Alice** (the sender), **Bob** (the receiver), and **Eve** (the
attacker).

---

## The big picture: everyone is shouting in one room

The three laptops are on the same Wi-Fi. Instead of Alice handing a note *directly* to
Bob, she **shouts her message to the whole room**. Bob hears it — but so does everyone
else, including Eve.

This matters: Eve does **not** have to secretly sit "in the middle" of a wire. She is
just another person in the room with good ears. She hears every message automatically.
That is why security here cannot rely on *hiding* the message — it has to rely on
**locking** it.

There is also one quiet, private side-channel used **once**: a direct handshake where
Bob gives Alice his personal padlock (his public key). We will come back to why that one
trusted moment is what makes everything else safe.

---

## How a message is packaged

Every shout is wrapped like a parcel:

- an **address label** on the outside — who it's from, who it's for, a unique ID, a
  timestamp. **This label is readable by anyone**, like the address on an envelope.
- the **secret contents** inside — the actual voice, locked up.

Because a shout can only be so loud, Alice breaks the parcel into many small
**numbered slips** and shouts them one by one. Bob collects all the slips with the same
ID and puts them back in order. (See `diagram_frame_and_jam.svg` for a picture of this.)

There are **two ways** Alice can lock the contents, and the whole project is really a
comparison of the two:

| | **Strong mode** | **Weak mode (autokey)** |
|---|---|---|
| Locks used | 3 nested locks + a signature | 1 simple scramble |
| Needs a setup handshake | yes | no (just a shared password) |
| Can Eve forge it? | **no — she gets caught** | **yes — undetectable** |

---

## Strong mode: how the message is locked (encryption)

Imagine Alice's voice recording going into a series of nested boxes:

1. **Box 1 (DES):** she puts the recording in a box and locks it with a small key.
2. **Box 2 (AES):** she puts *that whole locked box* inside a second, stronger box and
   locks it with a different key.
3. **The key problem:** now Bob needs those two keys to open the boxes — but she can't
   just shout the keys, or Eve would hear them. So she puts the two keys in a **tiny
   lockbox that only Bob's padlock can close**, using the padlock Bob gave her in the
   private handshake. Only Bob's personal key can open it.
4. **The wax seal (signature):** finally Alice stamps the whole parcel with her personal
   seal — something only *she* can make, that changes if even one letter of the parcel
   is altered.

So what flies across the room is: a double-locked box of audio + a lockbox of keys only
Bob can open + Alice's unforgeable seal.

### How Bob opens it (decryption)

Bob does it all in reverse, but **checks the seal first**:

1. **Check Alice's seal.** If it's intact and genuinely hers, the parcel is authentic
   and untouched. If not, he stops trusting it immediately.
2. **Open the key lockbox** with his personal key → he gets the two box keys.
3. **Open Box 2, then Box 1** → the original voice recording.

---

## Weak mode: the "simple cipher" (autokey)

Here Alice and Bob just agree on a **password** ahead of time and use it to scramble the
recording. No handshake, no keys sent, **no wax seal**. It is fast and simple — and, as
we'll see, easy to break. It exists precisely so the report has something to crack.

---

## How Eve breaks the weak mode

Here is the clever part. Every voice recording begins with the **exact same 44-byte
"file header"** — a standard chunk that says "this is an audio file, this long, at this
quality." It's like every letter in the kingdom starting with the identical printed
letterhead.

Eve already knows what that letterhead *should* say. She also sees the scrambled
version of it. By comparing "what it should be" against "what it looks like scrambled,"
she can work backwards and figure out the **password** — and the scrambling method is
built so that once the start unravels, the **rest of the message unravels on its own**.

She tries a few guesses for the password length, and the correct one is obvious because
only it reproduces the whole known letterhead perfectly.

**Result:** Eve now has the password *and* a clean recording of the real person's voice.
That voice sample is the ammunition for the next attack.

---

## Why Eve *cannot* break the strong mode

She tries two things and both fail:

- **Opening the key lockbox.** The two box-keys were sealed with *Bob's* padlock. Eve
  only has her own. She cannot open it — only Bob can. So she never gets the keys.
- **Guessing the keys by brute force.** The project actually *measures* how fast a laptop
  can try keys, then calculates how long trying them all would take: the two boxes
  together have so many possible keys that it would take **longer than the age of the
  universe**, many times over. It is not going to happen.

She can confirm the locked box "looks like pure random noise" with statistics — there's
no pattern to grab onto. The one genuinely weak spot is that the project uses a
deliberately *small* lockbox padlock (256-bit RSA) that a determined mathematician could
pick apart offline — and the report is honest about that. But just by *listening*, Eve
gets nothing.

**The lesson:** the weak mode leaks because its secret is tangled up with something Eve
already knows (the letterhead). The strong mode's secret keys never travel in a form she
can crack.

---

## How Eve forges a voice (the voice clone)

Once Eve has cracked a weak-mode message, she has a sample of the real person's voice.
She feeds that sample to an AI voice-cloning model, **types a brand-new sentence**, and
the model speaks *that sentence in the victim's voice*. She then shouts it to the room as
if it were from Alice. Because weak mode has no wax seal, Bob has no way to know it isn't
really her.

(If the AI model isn't installed, she falls back to a plain computer voice nudged toward
the victim's pitch — a weaker imitation, but the attack still runs.)

---

## How Eve jams the channel (and reads it anyway)

Eve can't *delete* a shout once it's out — everyone already heard it. So she does
something sneakier. The moment Alice starts shouting her numbered slips, Eve starts
**shouting her own fake slips with the same ID number**, as fast as she can.

Bob is collecting slips by ID. He can't tell Eve's fakes from Alice's real ones, so his
final reassembled message is a **jumble of real and fake** — it comes out as garbage.
From Bob's side, the message is jammed.

But here's the trick: Eve quietly marks her own fake slips with a secret tag only she
recognizes. So **she** keeps only the *real* slips and ignores her own noise — meaning
**Eve ends up with the clean, complete message while Bob gets static**. She has read it
(and can crack or forge it) *before* Bob could even use it.

(She's also careful never to jam her *own* forged messages — she keeps a list of the IDs
she sent herself.)

The right-hand side of the diagram shows exactly this split: same slips go to both, but
Bob reassembles noise and Eve reassembles the real thing.

---

## How Bob catches tampering and forgery

This is the payoff — the whole point of the strong mode.

- **Tampering:** Alice's wax seal is tied to the *exact contents* of the parcel. If Eve
  changes a single thing — the audio, the "to" field, anything the seal covers — the
  seal no longer matches. Bob recomputes it, sees the mismatch, and marks the message
  **TAMPERED**. He even shows the original seal value next to the one he computed so you
  can see they differ.

- **Forgery:** Suppose Eve builds a whole new parcel and tries to seal it. She can only
  make it with *her own* seal, because she doesn't have Alice's. Bob checks it against
  **Alice's known seal** (the one tied to the padlock from that trusted handshake) — it
  doesn't match → **TAMPERED**. And faking the *address label* to show Alice's IP doesn't
  help: Bob trusts the **seal, not the label**.

- **The one unforgeable moment:** everything hinges on that first private handshake,
  where Bob pinned Alice's real padlock. If someone later tries to replace Alice's pinned
  padlock with a different one, the system refuses — that would be the classic
  "pretend to be Alice" attack, and it's blocked.

- **Weak mode has no defense:** autokey messages carry **no seal at all**, so Bob can
  never prove who really sent them. Every weak-mode message is marked **UNVERIFIED** —
  "this played, but I can't prove it came from the person named." That is the warning the
  whole project is designed to demonstrate.

---

## One-line summary

> Shouting in a room is fine **if** the message is locked and sealed in a way only the
> real two people can produce. The strong mode does that and catches every forgery. The
> weak mode skips the seal to save effort — and the attacker walks right through it,
> jamming the real message, reading it first, and even speaking in the victim's voice.
