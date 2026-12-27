//! What one evaluation may do. Sizes that each look harmless multiply, so
//! every loop of [`super::evaluate`] whose length somebody can choose takes
//! its steps from one [`Budget`], and what a policy lists can be walked in no
//! other way ([`Costly`]).

use std::cell::Cell;

use super::MAX_WORK;

/// More would have to be done than an evaluation may.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TooMuch;

impl std::fmt::Display for TooMuch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Too much to evaluate at once: ask for fewer resources")
    }
}

/// The steps left.
#[derive(Debug)]
pub struct Budget(Cell<usize>);

impl Default for Budget {
    fn default() -> Self {
        Self::new(MAX_WORK)
    }
}

impl Budget {
    pub fn new(steps: usize) -> Self {
        Self(Cell::new(steps))
    }

    pub fn spend(&self, steps: usize) -> Result<(), TooMuch> {
        self.0.set(self.0.get().checked_sub(steps).ok_or(TooMuch)?);
        Ok(())
    }

    /// Whether the sum of `sizes` is left, before anything is built from what
    /// they are the sizes of. Spends nothing.
    pub fn covers(&self, sizes: impl IntoIterator<Item = usize>) -> Result<(), TooMuch> {
        let mut left = self.0.get();
        for size in sizes {
            left = left.checked_sub(size).ok_or(TooMuch)?;
        }
        Ok(())
    }

    /// `items`, each for one step.
    pub fn each<I: IntoIterator>(&self, items: I) -> Steps<'_, I::IntoIter> {
        Steps {
            budget: self,
            items: items.into_iter(),
        }
    }
}

pub struct Steps<'b, I> {
    budget: &'b Budget,
    items: I,
}

impl<I: Iterator> Iterator for Steps<'_, I> {
    type Item = Result<I::Item, TooMuch>;

    fn next(&mut self) -> Option<Self::Item> {
        let item = self.items.next()?;
        Some(self.budget.spend(1).map(|()| item))
    }
}

/// A list that can only be walked with a budget.
#[derive(Debug)]
pub struct Costly<'a, T>(&'a [T]);

impl<T> Clone for Costly<'_, T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> Copy for Costly<'_, T> {}

impl<'a, T> Costly<'a, T> {
    pub fn new(items: &'a [T]) -> Self {
        Self(items)
    }

    pub fn len(self) -> usize {
        self.0.len()
    }

    pub fn each(self, budget: &Budget) -> Steps<'_, std::slice::Iter<'a, T>> {
        budget.each(self.0)
    }
}
