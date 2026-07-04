# 00 — Setup (do this once, don't skip it)

## 1. Check you have Python

Open a terminal and run:

```bash
python3 --version
```

You need `3.9` or higher. If that command isn't found, install Python first
(on Windows/Mac, download from python.org; on Linux, use your package
manager, e.g. `sudo apt install python3`).

## 2. Install pytest (the test-runner we'll use)

```bash
python3 -m pip install pytest
```

`pytest` is a tool that finds every file named `test_*.py`, runs every
function inside it named `test_*`, and tells you which passed/failed. You
don't need it to run the mini-projects themselves — only to run the
automated test files the fast way. (Every test file in this course also
works with plain `python3 test_mini_whatever.py`, no pytest required, in
case you'd rather not install anything yet.)

## 3. Prove your setup works

This folder has two tiny files: `hello.py` (the "code") and `test_hello.py`
(the "test"). Open both and read them — they're intentionally trivial.

Run the code directly:

```bash
cd code/course/00-setup
python3 hello.py
```

You should see:
```
2 + 3 = 5
```

Now run the test:

```bash
python3 -m pytest -v test_hello.py
```

You should see one test, `test_add`, marked `PASSED`. If you see that,
your environment is correctly set up and you're ready for Topic 1.

## 4. One habit you'll use in every topic from here on

Every topic's mini-project follows the same loop:
1. Read the `README.md` for that topic.
2. Open `mini_<name>.py` and read it top to bottom.
3. Run it directly (`python3 mini_<name>.py`) to see it work on a couple of
   built-in examples.
4. Run its tests (`python3 -m pytest -v test_mini_<name>.py`) and see every
   case pass.
5. **Try to break it** — the README will suggest a specific attack input to
   try. Add it as a new test case, watch it fail or pass, and understand why.

That last step is the most important one in this whole course. A security
control you haven't tried to break is a control you don't actually
understand yet.
</content>
