// Mermaid's tooltips call `selection.transition()`, which exists only once d3-transition has patched d3-selection's
// prototype. Mermaid imports `select` from "d3", whose package declares no side effects, so the bundler drops the
// d3-transition import that would apply the patch, and hovering a diagram node threw
// "tooltipElem.transition is not a function". Importing it here keeps the patch in the bundle.
import "d3-transition";
