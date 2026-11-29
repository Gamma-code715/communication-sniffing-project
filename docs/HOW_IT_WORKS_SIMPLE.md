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

A one-minute recording would be thousands of slips — too many for a busy Wi-Fi to carry
without dropping some, and a few dropped slips mean Bob can never finish the parcel. So
Alice first shrinks the recording to **telephone quality** (still perfectly clear speech,
just not music-grade), which cuts it to about a fifth of the slips. And when she is shouting
so fast that the room can't take the next slip for a moment, she **waits a breath and shouts
that same slip again** instead of letting it fall on the floor — otherwise one dropped slip
on a slow network would ruin the whole minute-long parcel. She also shouts each slip
**straight at Bob** as well as to the whole room, because some networks quietly ignore
"to the whole room" shouts — this way the message still reaches Bob, while the room copy
keeps Eve able to listen.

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

## Why *listening* and *guessing* get Eve nowhere

Two obvious attacks both fail:

- **Opening the key lockbox directly.** The two box-keys were sealed with *Bob's* padlock.
  Eve only has her own. She cannot open it — only Bob can. So she never gets the keys.
- **Guessing the keys by brute force.** The project actually *measures* how fast a laptop
  can try keys, then calculates how long trying them all would take: the two boxes
  together have so many possible keys that it would take **longer than the age of the
  universe**, many times over. It is not going to happen.

She can confirm the locked box "looks like pure random noise" with statistics — there's
no pattern to grab onto. So the DES and AES boxes themselves are solid.

## How Eve *does* break the strong mode — picking the small padlock (factoring RSA)

There is one deliberately weak link, and the whole report hinges on it: **Bob's padlock
is far too small.** A real padlock like this is built from a gigantic number that is
secretly two big prime numbers multiplied together. Its safety depends on nobody being
able to work *backwards* from the big number to those two secret primes. For a proper-size
padlock that is hopeless. But this project uses a deliberately tiny one (256-bit RSA), and
for a number that small a laptop **can** work backwards and find the two primes in
**seconds**.

Here is Eve's attack, step by step:

1. **Grab Bob's padlock.** The padlock (his *public* key) is public on purpose — Eve just
   asks Bob's app for it, exactly like a normal sender would before the handshake.
2. **Split the number.** She feeds the padlock's big number to a fast factoring tool
   (*yafu*) that splits it back into its two secret primes.
3. **Rebuild Bob's private key.** With those two primes she can reconstruct *Bob's own
   private key* — the very thing only Bob was supposed to have.
4. **Open everything.** Now she opens the key lockbox, takes the two box-keys, opens Box 2
   and Box 1, and hears the real recording.

**But isn't factoring supposed to be impossible?** Fair question — and for a *real* padlock
it basically is. A full-size padlock's number is so colossal that there is no clever way in,
and simply trying the possibilities one by one would take **longer than the age of the
universe** — the very same wall the brute-force attacks hit. Two things let this one fall:

1. **It's deliberately tiny.** A real padlock uses a number hundreds of digits long; this
   project uses one about a quarter of that size, on purpose, as the thing the report is
   meant to crack.
2. **The tool doesn't guess — it takes a shortcut.** It never dumbly tries every possibility.
   It uses a mathematical trick (called a *sieve*) that is dramatically faster — but the
   shortcut only *stays* fast for small numbers. Make the number full-size again and even the
   shortcut dies, back past the age of the universe.

So RSA itself is **not** broken. A real padlock is still perfectly safe; this one was simply
built small enough that the shortcut finishes in the time it takes to get a coffee.

**The lesson:** the strong ciphers (DES, AES) were never the problem — the problem is that
their keys were locked inside a padlock that was too small to be safe. A strong lock on a
weak key is still a weak system. (Autokey leaks for a different reason: its secret is
tangled up with the letterhead Eve already knows.)

---

## How Eve forges a voice (the voice clone)

Once Eve has cracked a weak-mode message, she has a sample of the real person's voice.
She feeds that sample to an AI voice-cloning model, gives it **a brand-new sentence**, and
the model speaks *that sentence in the victim's voice*. She then shouts it to the room as
if it were from Alice. Because weak mode has no wax seal, Bob has no way to know it isn't
really her.

She can supply that sentence two ways. She can **type** it — or she can just **speak it in
her own voice and let the computer write it down** (an automatic transcriber turns her
recording into text), and then that text is spoken back in the *victim's* voice. So Eve
talks naturally into her microphone, and out comes the victim saying her words. Typing and
speaking end at the same place; speaking is just hands-free.

(If the AI model isn't installed, she falls back to a plain computer voice nudged toward
the victim's pitch — a weaker imitation, but the attack still runs.)

---

## When the room won't carry Eve's shout — she becomes the middleman

Everything above assumes Eve *hears* Alice's message — the project's picture is a room where
every shout reaches everyone. On a plain home network that's true. But some networks (many
phone hotspots, campus Wi-Fi) are built like a room full of **soundproof booths**: Alice's
note to Bob is carried **only to Bob**, and Eve — in her own booth — never hears it. The
"everyone hears everything" shout is quietly dropped before it reaches her.

Eve has a trick for that, and it's a classic real-world attack. On a local network each
device finds another by asking out loud *"who is Bob? tell me your address,"* and whoever
answers is believed — there is **no check** that the answer is honest. So Eve lies to both
sides at once:

- she tells **Alice**: *"I am Bob,"*
- she tells **Bob**: *"I am Alice."*

Now Alice's notes meant for Bob are physically handed to **Eve** (and Bob's too). Eve sits
**in the middle of the wire**: she **copies every note** — so she can crack, forge or tamper
exactly as before — and then **passes it straight on to the real Bob**, so the conversation
looks perfectly normal to both of them. Neither knows Eve is there. (This is called *ARP
spoofing*; to set it up, Eve first scans the network to learn Alice's and Bob's addresses.)

The lesson is unchanged: **secrecy of the path buys nothing.** Whether Eve overhears a shout
or quietly reroutes a private note through herself, the strong mode's seal still catches any
change or forgery, and the weak mode still has no defense.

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

- **Tampering (and you can hear it):** once Eve has broken the padlock (above) she has the
  real recording. She **bleeps out a few sections** of it — replaces short stretches with
  a soft beep — re-locks it with Bob's real padlock, and stamps it with *her own* seal. Bob
  can open and **play** it, so he actually *hears* the sender's voice with bleeps over the
  altered parts — but the seal is Eve's, not Alice's, so he marks it **TAMPERED**. The
  message is both heard *and* caught.

- **Forgery:** Eve can even put the *genuine* recording back on the channel unchanged. It
  still fails, for the same reason: she can only stamp it with *her own* seal, because she
  doesn't have Alice's. Bob checks it against **Alice's known seal** (the one tied to the
  padlock from that trusted handshake) — it doesn't match → **TAMPERED**. So breaking the
  *secrecy* of a message does **not** let Eve pretend to be Alice. And faking the *address
  label* to show Alice's IP doesn't help: Bob trusts the **seal, not the label**.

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
> real two people can produce. Strong mode's seal catches every forgery and every edit —
> even after Eve picks its deliberately tiny padlock and reads the message, she still
> cannot *stamp Alice's seal*, so Bob always catches her. Weak mode skips the seal to save
> effort — and the attacker walks right through it, jamming the real message, reading it
> first, and even speaking in the victim's voice. **Reading a message and being able to
> fake one are two different powers; only the seal stops the second.**
