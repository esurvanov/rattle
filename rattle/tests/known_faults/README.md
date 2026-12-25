# Known faults of the front end

43 small programs, one for each fault that `docs/THREAT_MODEL_DETAILS.md` listed in Anthropic's first release and that shows in a program built with that release. Each folder has `main.rt` or `main.rs`, `twin.rs`, the same program for `rustc`, and sometimes a second crate, `dep.rs`.

`answers.json` has the line of the document as it was then, how the twin ends, and today's answer of our compiler. `check.py` asks the compiler again and fails if an answer has changed, whichever way. Its first lines say how to run it, and what to do when a fault is gone.

The programs come from [TwinRattle](https://github.com/SuarezPM/RATTLEd/tree/main/twinrattle/kfb), by Pablo M. Suárez, under Apache-2.0. The numbers are those of its items (001 is KFB-001 there). It has 24 more, whose fault didn't show in the first release, so they aren't here.
