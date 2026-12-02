// SYNTHETIC TEST FIXTURE - intentionally vulnerable React component.
import React from "react";
import _ from "lodash";
import axios from "axios";

export function Comment({ comment }) {
  // XSS: raw HTML from the server/user rendered into the DOM.
  return <div className="comment" dangerouslySetInnerHTML={{ __html: comment.body }} />;
}

export function Profile({ user }) {
  // javascript: URL from user data.
  return <a href={"javascript:" + user.website}>website</a>;
}

export function Calculator({ expression }) {
  // Code injection.
  const result = eval(expression);
  const fn = new Function("x", expression);
  return <span>{result}{fn(1)}</span>;
}

export async function loadSettings(userJson) {
  // Prototype pollution sink with a vulnerable lodash version.
  const settings = _.merge({}, JSON.parse(userJson));
  const res = await axios.get("/api/settings/" + settings.id);
  return res.data;
}

export function Search({ query }) {
  const re = new RegExp(query);
  document.getElementById("out").innerHTML = query;
  return <span>{String(re)}</span>;
}
