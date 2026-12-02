# SafeYOLO factory monitor sample

The site is the single file `site/index.html`. Open it in a browser or upload it as `index.html` to a static website. Its CSS, JavaScript and fixtures are embedded. The page makes no API calls. Following a public evidence link opens GitHub.

To serve a local copy with Python 3, open a terminal in the extracted bundle directory and run:

```sh
python3 -m http.server 8000 --bind 127.0.0.1 --directory site
```

Open `http://127.0.0.1:8000/`. On a static host, share `#work/124` to go directly to the delayed review, `#ci/123-1` for the blocking job, or `#pilot/handoff` for the historical handoff. A page refresh preserves the selected record.

For the SafeYOLO guest route, serve just the site directory on the selected guest's app port. The owning host can publish that port to its local or tailnet audience through the installed `safeyolo agent publish` command. The returned URL and separate unlock code belong to that publication. [Operator publication guide](https://github.com/craigbalding/safeyolo/blob/3b9fc270ede95f521b02570c026bcc534adb73d0/docs/operator-guide.md#share-a-guest-web-app)

The Work and Improvements views use synthetic traces, budgets and role activity, with one measured diagnostic result explicitly identified. Pilot evidence identifies the historical GitHub jobs and attributes the handoff measurements to Sylab. The role bindings come from the shipped native backlog contracts. The report shows a fixed observation time. No running instance, private room, credentials or application server is needed.

`EPIC.md` is the proposed GitHub parent issue. Its terminal transcripts and production report command describe work to implement.
