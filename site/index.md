---
layout: default
title: SafeYOLO Dispatch
permalink: /dispatch/
---

# SafeYOLO Dispatch

{% assign editions = site.pages | where: "dispatch_schema", "safeyolo.dispatch/v1" | sort: "end" | reverse %}
{% assign editorial_attribution = '<p><strong>Attribution:</strong> Editorial synthesis (Relay coordinator)</p>' %}
{% capture edition_markup %}
{% for edition in editions %}
{% assign id_prefix = edition.url | slugify | append: "-" %}
{% assign heading_id = ' id="' | append: id_prefix %}
<article>
  {{ edition.content | markdownify
    | replace: '<h4', '<h5' | replace: '</h4>', '</h5>'
    | replace: '<h3', '<h4' | replace: '</h3>', '</h4>'
    | replace: '<h2', '<h3' | replace: '</h2>', '</h3>'
    | replace: '<h1', '<h2' | replace: '</h1>', '</h2>'
    | replace: ' id="', heading_id }}
  <p><a href="{{ edition.url | relative_url }}">Link to this edition</a></p>
</article>
{% endfor %}
{% endcapture %}
{% if edition_markup contains editorial_attribution %}
{{ editorial_attribution }}
{% endif %}
{{ edition_markup | remove: editorial_attribution }}

- [How SafeYOLO coordinates work](/topics/coord/)
- [SafeYOLO on GitHub](https://github.com/craigbalding/safeyolo)
