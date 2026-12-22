---
layout: post
title:  "Root on iPadOS 18.6.2"
categories: Infosec
pin: false
published: true
---

![ipad]({{ '/assets/images/darkswordipad/shell.png' | relative_url }})
> Root shell on iPadOS 18.6.2 with Darksword

## Purpose
I was really interested in the Darksword exploit chain, having read about it here and there, and while procastinating during my exams, I revisited it!

Fortunately, I had an iPad that I used for school, running iPadOS 18.6.2 which happens to be the be the iOS version most commonly hit by the Darksword exploit! Unfortunately for me, the [sample that was captured in the wild](https://github.com/htimesnine/DarkSword-RCE) did not include the required offsets for the iPad :(

My device: iPad Air 5, M1 (`t8103`), iPadOS 18.6.2, build `22G100`, running `xnu-11417.140.69`.

what was my goal with getting a root shell? I wanted filesystem access.
why? I don’t know.

## Utilizing the Darksword chain

using the publicly acquired [darksword chain from github](https://github.com/htimesnine/DarkSword-RCE), I rebuilt the exploit, finding the offsets for iPadOS 18.6.2. Initially I was trying to find the offsets myself, but realized that we could have just referenced [rooootdev/lara](https://github.com/rooootdev/lara) for many of the iPad offsets.

The 4 stages:

1. **RCE** in Safari's WebContent, a JavaScriptCore GC use-after-free
2. **SBX0** into the GPU process via a WebGL IPC inconsistency
3. **SBX1** into `mediaplaybackd` through CoreMedia XPC endpoints
4. **LPE** against XNU, a socket/`inpcb` race against a physically contiguous mapping obtained through `IOSurfaceCreate`

Looking at `rce_worker_18.6.js`(stage 1 of the exploit), we can see the list of the devices supported on this build, which does not include iPads. 
```js
'18,6,2': {
    [0x27101c000n]: "iPhone11,2_4_6_22G100",
    [0x271004000n]: "iPhone11,8_22G100",
    [0x271118000n]: "iPhone12,1_22G100",
    ...
}
```

Delivery is via a drive-by: `index.html` plants a 1×1 iframe at `opacity: 0.01`, `frame.html`. 
The frame then utilizes `document.write` to write a deferred script tag, and `rce_loader.js` pulls each stage from the staging host. 
Stages 1 to 3 run inside a `Worker` created from a `Blob` URL. 
We can simply host the exploit on a local http server and just visit it with the iPad to trigger the exploit.

## Issues
The issue with the sample was that it didn't support iPads or iPadOS in general, so we would need to port it.

Based on the device identifiers in the offset tables, only iPhone 11,2 (iP XS) to  iPhone 17,5 (iP 6E) are explicitly supported, which are the A12 to A18 pro chips. This was just a small issue with it was just the fingerprinting, where the iPadOS version regex doesn't exist on it. 

However, this also meant that the stage 2 (`SBX0` exploit) was not explicitly built for the M1 chip in our iPad. I initially thought that it meant the exploit wouldn't work on this device. Fortunately, we can see later that the GPU Heap grooming for A15 works for M1 as well!

Initially, I tried delivering the exploit through Safari, where we hosted the code and let the iPad connect to it.
Stages 1→3 ran, stage 4 reached kernel read/write after fixing some device-family defects. It then deadlocked in its own MIG filter bypass, and although for the purposes of darksword, this was enough for them to extract device information, it wasn't enough for me to get root.

Here is where I decided to pivot to another repository, an [app by wh1te4ever](https://github.com/wh1te4ever/darksword-kexploit-fun). 

## darksword-kexploit-fun
[wh1te4ever/darksword-kexploit-fun](https://github.com/wh1te4ever/darksword-kexploit-fun) is a separate, public implementation built on the same kernel bug family, from opa334's kernel R/W plus XPF for offsets. 

It differs quite a lot from the captured chain, it doesn't use Safari to make a drive-by, and of course no payload from the sample. 

It's built as an app, so we can self sign it and install on our iPad, which also means that we require access to the iPad, instead of it being an unauth attack like the original darksword.
Since this version of the exploit avoids the MIG bypass that the ITW darksword would hang in, it is what allowed us to get root!

The app gives us a kernel R/W and a remote-call primitive. It finds a target process, injects a guard exception into its threads and from there, it can call arbitrary functions inside it. I then added an interactive command interpreter on top with toybox so that we kind of have a shell on the device!

## Signed System Volume(SSV)

SSV doesnt allow us to write to / . so even having root only helps us to write places like to `/var/root/file.txt` and `/var/db/lockdown`, because those are DAC protected. Since we have code running in `notifyd`, with `getuid()` returning 0, we pass DAC but not SSV


## WeirdTrick
In order to get root, we will use the new `WeridTrick` exploit, which maps a kernel stack into userspace, lets the kernel build a `posix_cred` there during `setgid()`, races `cr_uid` to 0 with `LDXR`/`STXR`, and then the kernel itself commits that cred to the RO zone. 

While working on this, wh1te4ever added something called `WeirdTrick`, which doesn't require a PPL bypass.

1. Map a kernel buffer into userspace through an IOGPU notification queue (`IOSharedDataQueue`).
2. Free kernel stacks so new allocations come from those user-mapped pages.
3. Park worker threads so that their kernel stacks now live in pages we can see from userspace.
4. Work out which ones landed there by reading `thread->kernel_stack`.
5. Release one to spin inside `setgid()`, so the kernel builds a `posix_cred` on that stack.
6. Find the gid triple in the now user-visible page and swap `cr_uid` to `0` with `LDXR`/`STXR`.

This makes it such that the credential write is an ordinary userspace store to a page that happens to also be a kernel stack. Then the kernel itself commits that cred through to the read-only zone, allowing us to write UID by corrupting input. 

Since iOS doesnt ship a shell and coreutils, we can't naturally have a shell. I cross-compiled **toybox** for iOS arm64/arm64e as a static library and call its applet `main()` functions in-process.



## Some other notes

### Symbol recovery
`blacktop/symbolicator` is a community signature database that identifies kernel functions by the panic and assert strings they reference, used it to apply symbols to our kernelcache, which helped name around 95% of the functions in this kernelcache
### Cross-reference mapping
Signatures name *functions*, but a lot of what we needed were *data globals*. 
To resolve this, we decode `__TEXT_EXEC`, to resolve every `ADRP(+ADD/LDR/STR)` global reference, and attribute each one to the symbolized function containing it.
we are then able to see which `__DATA_CONST` global is referenced by the function carrying the panic string "Attempting to get task policy on kernel_task?" where if the answer is a single global, that's the corresponding `kernel_task`!

### PAC discriminators 
Signed pointer fields can be matched across two kernelcaches by their ptrauth discriminator, which stays stable even when struct layout shifts.
### Missing PPL Bypass
While being stuck previously, I thought that I would not be able to get root since writing `0` to our own `cr_uid` (the struct that stores our EUID in XNU) was not possible, because `ucred`'s  `cr_posix` lives in a Read-only zone, and my kernel writes just wouldn't stick.

### Persistence
TODO

## References

- [DarkSword iOS exploit chain writeup by google](https://cloud.google.com/blog/topics/threat-intelligence/darksword-ios-exploit-chain)
- [htimesnine/DarkSword-RCE](https://github.com/htimesnine/DarkSword-RCE) public sample
- [blacktop/symbolicator](https://github.com/blacktop/symbolicator) symbolicating the kernelcache
- [blacktop/ipsw](https://github.com/blacktop/ipsw) ofc
- [opa334/XPF](https://github.com/opa334/XPF) runtime kernel offset finder, using `xpf_test` to print a dictionary for our kernelcache, verifying kernel base/pointer_mask/T1SZ_BOOT
- [wh1te4ever/darksword-kexploit-fun](https://github.com/wh1te4ever/darksword-kexploit-fun) The app we built off of.
- [rooootdev/lara](https://github.com/rooootdev/lara) M series iPad handling reference for the exploit
- [toybox](https://github.com/landley/toybox) busybox for iOS
