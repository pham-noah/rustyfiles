//! A tab dragged onto the edge of the folder splits the view (discussion 3230): the tab's folder and the one of the tab used before it
//! stand side by side in one tab. Let go of in the middle, the tab goes into a window of its own, as before.

use gpui::*;
use rf_ui::FluentBuilder as _;

use super::{TabDrag, Workspace, dual_pane_allowed, recent_order};
use crate::theme::Palette;

/// The share of the folder's width (or height, with the panes one above the other) that each edge takes. WHY not half: the middle
/// has to stay wide enough to hit for the drop that was there before, the new window.
const EDGE: f32 = 0.3;

/// Where a dragged tab would go in the split.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct TabSplit {
    /// The tab it joins (an index into the window's tabs).
    partner: usize,
    /// It becomes the first pane (the left or the upper one), not the second.
    first: bool,
}

/// The edge `at` is over, in a folder that begins at `start` and is `size` long: the first pane's (`Some(true)`), the second one's
/// (`Some(false)`) or none. `reversed`: the first pane stands at the far end (right to left).
fn edge_at(at: f32, start: f32, size: f32, reversed: bool) -> Option<bool> {
    let share = (at - start) / size;
    if !(0. ..=1.).contains(&share) {
        return None;
    }
    let near = share < EDGE;
    (near || share > 1. - EDGE).then_some(near != reversed)
}

/// The tab that dragged tab `ix` joins: of the others, the one used last. WHY not the tab in front: the press that starts a drag
/// brings the dragged tab itself to the front. `order` is [`recent_order`]'s.
fn partner_of(ix: usize, order: &[usize]) -> Option<usize> {
    order.iter().copied().find(|i| *i != ix)
}

impl Workspace {
    /// A tab dragged over the folder: finds the edge it is over, so that the half it would take is shown.
    pub(super) fn tab_split_over(&mut self, ev: &DragMoveEvent<TabDrag>, cx: &mut Context<Self>) {
        let ix = ev.drag(cx).ix;
        let (at, b) = (ev.event.position, ev.bounds);
        let to = b.contains(&at).then(|| self.tab_split_at(ix, at, b, cx)).flatten();
        if self.tab_split != to {
            self.tab_split = to;
            cx.notify();
        }
    }

    fn tab_split_at(&mut self, ix: usize, at: Point<Pixels>, b: Bounds<Pixels>, cx: &App) -> Option<TabSplit> {
        let first = if cx.global::<crate::settings::Settings>().dual_pane_vertical {
            edge_at(f32::from(at.x), f32::from(b.left()), f32::from(b.size.width), gpui::layout_rtl())
        } else {
            edge_at(f32::from(at.y), f32::from(b.top()), f32::from(b.size.height), false)
        }?;
        let partner = partner_of(ix, &recent_order(&self.tab_uses()))?;
        // (a tab holds two panes at most, and Settings and the Open / Save window stay single, as in `toggle_dual_pane`)
        let joins = |i: usize| {
            self.tabs.get(i).is_some_and(|t| {
                t.right.is_none() && dual_pane_allowed(self.picker.is_some(), matches!(t.left.read(cx).location(), super::Location::Settings))
            })
        };
        (joins(ix) && joins(partner)).then_some(TabSplit { partner, first })
    }

    /// Tab `ix` was let go of over an edge: it becomes a pane of the tab it joins, with its history and selection, and has the focus.
    pub(super) fn split_with_tab(&mut self, ix: usize, to: TabSplit, window: &mut Window, cx: &mut Context<Self>) {
        let TabSplit { partner, first } = to;
        // (the indexes are from the last move of the pointer: a tab may have closed since, its drive pulled out)
        if ix == partner || ix >= self.tabs.len() || partner >= self.tabs.len() || self.tabs[ix].right.is_some() || self.tabs[partner].right.is_some() {
            return;
        }
        let dragged = self.tabs.remove(ix).left;
        let partner = if ix < partner { partner - 1 } else { partner };
        let tab = &mut self.tabs[partner];
        for v in [&dragged, &tab.left] {
            v.update(cx, |v, _| v.dual = true);
        }
        tab.right = Some(if first { std::mem::replace(&mut tab.left, dragged) } else { dragged });
        tab.right_active = !first;
        self.tab_scrolled_to = None;
        self.activate(partner, window, cx);
        cx.notify();
    }

    /// The two halves shown over the folder while a tab is held over an edge: the one it would take in the accent colour, and the
    /// other with the name of the folder that will stand there (what is behind it is the dragged tab's own folder).
    pub(super) fn render_tab_split(&self, p: &Palette, cx: &App) -> Option<AnyElement> {
        // (a drag that ended elsewhere, or with Escape, sends no last move)
        let TabSplit { partner, first } = self.tab_split.filter(|_| cx.has_active_drag())?;
        let side_by_side = cx.global::<crate::settings::Settings>().dual_pane_vertical;
        let name = |i: usize| self.tabs.get(i).map(|t| t.name.clone().unwrap_or_else(|| t.left.read(cx).title(cx)));
        let (dragged, partner) = (name(self.active)?, name(partner)?);
        let half = |text: String, lit: bool| {
            div()
                .flex_1()
                .min_w_0()
                .min_h_0()
                .flex()
                .items_center()
                .justify_center()
                .p_4()
                // (opaque: the palette's own lets the window's material through, and here the list behind it)
                .bg(Hsla { a: 1., ..p.content_bg })
                .text_color(if lit { p.text } else { p.text_secondary })
                .child(div().min_w_0().overflow_hidden().text_ellipsis().whitespace_nowrap().child(text))
                .when(lit, |d| d.relative().child(div().absolute().inset_0().bg(p.accent.opacity(0.18)).border_2().border_color(p.accent)))
        };
        let (a, b) = if first { (half(dragged, true), half(partner, false)) } else { (half(partner, false), half(dragged, true)) };
        Some(div().absolute().inset_0().flex().when(!side_by_side, |d| d.flex_col()).child(a).child(b).into_any_element())
    }
}

#[cfg(test)]
mod tests {
    use super::{edge_at, partner_of};

    #[test]
    fn the_edges_split_and_the_middle_does_not() {
        // a folder from 300 to 1300
        assert_eq!(edge_at(310., 300., 1000., false), Some(true));
        assert_eq!(edge_at(590., 300., 1000., false), Some(true));
        assert_eq!(edge_at(800., 300., 1000., false), None);
        assert_eq!(edge_at(1010., 300., 1000., false), Some(false));
        assert_eq!(edge_at(1300., 300., 1000., false), Some(false));
        // outside it, and before it has been laid out
        assert_eq!(edge_at(299., 300., 1000., false), None);
        assert_eq!(edge_at(1301., 300., 1000., false), None);
        assert_eq!(edge_at(0., 0., 0., false), None);
    }

    #[test]
    fn right_to_left_the_first_pane_is_at_the_right() {
        assert_eq!(edge_at(10., 0., 1000., true), Some(false));
        assert_eq!(edge_at(990., 0., 1000., true), Some(true));
        assert_eq!(edge_at(500., 0., 1000., true), None);
    }

    #[test]
    fn a_dragged_tab_joins_the_tab_used_before_it() {
        // tab 2 was pressed, so it is the one used last; tab 0 was in front until then
        assert_eq!(partner_of(2, &[2, 0, 1]), Some(0));
        assert_eq!(partner_of(0, &[2, 0, 1]), Some(2));
        assert_eq!(partner_of(0, &[0]), None);
    }
}
