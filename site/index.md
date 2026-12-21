---
layout: default
title: SafeYOLO Dispatch
permalink: /dispatch/
---

# SafeYOLO Dispatch

{% assign editions = site.pages | where: "dispatch_schema", "safeyolo.dispatch/v1" | sort: "end" | reverse %}
{% for edition in editions limit:1 %}
{% assign id_prefix = edition.url | slugify | append: "-" %}
{% assign heading_id = ' id="' | append: id_prefix %}
<article>
  {{ edition.content | markdownify
    | replace: '<h4', '<h5' | replace: '</h4>', '</h5>'
    | replace: '<h3', '<h4' | replace: '</h3>', '</h4>'
    | replace: '<h2', '<h3' | replace: '</h2>', '</h3>'
    | replace: '<h1', '<h2' | replace: '</h1>', '</h2>'
    | replace: ' id="', heading_id }}
  <p><a href="{{ edition.url | relative_url }}">Permalink to this edition</a></p>
</article>
{% endfor %}

{% if editions.size > 1 %}
## Earlier editions

<ul class="edition-list">
{% assign newest_year = editions.first.end | date: "%Y" %}
{% assign oldest_year = editions.last.end | date: "%Y" %}
{% for edition in editions offset:1 %}
  {% assign year = edition.end | date: "%Y" %}
  {% if newest_year != oldest_year and year != previous_year %}
  <li><h3>{{ year }}</h3></li>
  {% endif %}
  {% assign previous_year = year %}
  {% assign headings = edition.content | markdownify | split: '<h3' %}
  <li><a href="{{ edition.url | relative_url }}">
    <strong>{% if edition.period == "weekly" %}Weekly · {{ edition.start | date: "%b %-d" }} – {% endif %}{{ edition.end | date: "%b %-d, %Y" }}</strong>
    {% if headings.size > 1 %}<span>{{ headings[1] | prepend: '<h3' | split: '</h3>' | first | strip_html | truncatewords: 16 }}</span>{% endif %}
  </a></li>
{% endfor %}
</ul>
{% endif %}

- [How SafeYOLO coordinates work](/topics/coord/)
- [SafeYOLO on GitHub](https://github.com/craigbalding/safeyolo)
