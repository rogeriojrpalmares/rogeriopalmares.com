{let e,t=async e=>{let{loadPyodide:t}=await import(
/* @vite-ignore */
new URL(e,self.location.origin).href+`pyodide.mjs`),n=await t({indexURL:e});return n.FS.writeFile(`harness.py`,`"""Runs the Python examples of the articles and chapters.

The page runs this in the browser (src/scripts/python-worker.js) and
tools/check-examples.py runs it on every pull request, so both give the same output.
"""
import builtins
import contextlib
import importlib
import io
import json
import linecache
import os
import sys
import tempfile
import traceback

MOST_OUTPUT = 20_000


class Output(io.StringIO):
    """Keeps the start of what is printed, so a runaway loop can't fill the memory."""

    def write(self, text):
        if self.tell() < MOST_OUTPUT:
            super().write(text[:MOST_OUTPUT])
        return len(text)


def no_input(prompt=""):
    raise RuntimeError("input() doesn't work on this page. Put the value in your code instead.")


def explain(error, own, folder):
    """The traceback a reader would see at home, with only the lines from their own code."""
    if isinstance(error, ModuleNotFoundError):
        # Pyodide adds advice about its own package tools, which this page doesn't offer.
        error.msg = f"No module named {error.name!r}. This page has only Python's standard library."
    report = traceback.TracebackException.from_exception(error)
    todo = [report]
    while todo:
        part = todo.pop()
        part.stack = traceback.StackSummary.from_list([f for f in part.stack if f.filename in own or inside(f.filename, folder)])
        for place in [*part.stack, part]:
            if inside(getattr(place, "filename", None), folder):
                getattr(place, "line", None)  # reads the line of code while the full name is still there
                place.filename = os.path.relpath(place.filename, folder)
        todo += [p for p in (part.__cause__, part.__context__) if p]
    return "".join(report.format()).strip()


def inside(file, folder):
    return bool(file and file.startswith(folder + os.sep))


def load(source, names, file):
    linecache.cache[file] = (len(source), None, source.splitlines(True), file)
    exec(compile(source, file, "exec"), names)


def run_example(blocks):
    """Run the last of some blocks of an article, after the ones before it.

    A block with a file name is saved in a folder that only exists for this run, so other blocks
    can read or import it. The other blocks share their names, like one long script.
    """
    *earlier, last = blocks
    names = {"__name__": "__main__"}
    home, path, modules, ask = os.getcwd(), sys.path[:], set(sys.modules), builtins.input
    with tempfile.TemporaryDirectory() as folder:
        folder = os.path.realpath(folder)
        try:
            os.chdir(folder)
            sys.path.insert(0, folder)
            importlib.invalidate_caches()
            builtins.input = no_input
            for number, block in enumerate(earlier, 1):
                if block.get("file"):
                    save(block)
                    continue
                error = attempt(block["source"], names, f"earlier example {number}", folder)[1]
                if error and not block.get("raises"):
                    return {"output": "", "error": error, "earlier": True}
            if last.get("file"):
                save(last)
                names = {"__name__": "__main__", "__file__": last["file"]}
            output, error = attempt(last["source"], names, last.get("file") or "this example", folder)
            return {"output": output, "error": error, "earlier": False}
        finally:
            builtins.input = ask
            sys.path[:] = path
            os.chdir(home)
            for name in set(sys.modules) - modules:
                if inside(getattr(sys.modules[name], "__file__", None), folder):
                    del sys.modules[name]


def save(block):
    os.makedirs(os.path.dirname(block["file"]) or ".", exist_ok=True)
    with open(block["file"], "w", encoding="utf-8") as f:
        f.write(block["source"])


def attempt(source, names, file, folder):
    """What the code printed, and its error if it had one."""
    output, error = Output(), None
    with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
        try:
            load(source, names, file)
        except BaseException as e:
            # sys.exit() and sys.exit(0) are how a script says that it ended well
            if not (isinstance(e, SystemExit) and e.code in (None, 0)):
                own = {file, *(f for f in linecache.cache if f.startswith("earlier example "))}
                error = explain(e, own, folder)
    return output.getvalue(), error


def answer(blocks):
    return json.dumps(run_example(json.loads(blocks)))
`),n.pyimport(`harness`)};self.onmessage=async({data:n})=>{let r;try{r=await(e??=t(n.base))}catch(e){self.postMessage({type:`unavailable`,reason:String(e)});return}n.type!==`load`&&(self.postMessage({type:`started`}),self.postMessage({type:`done`,result:JSON.parse(r.answer(n.code))}))}}