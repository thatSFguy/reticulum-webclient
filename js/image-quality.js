// Image size the sender picks before a picture is attached. The four tiers
// and their dimension/quality ladders are the mobile app's
// (ImageResolutionTier + ImageCompress), so a picture costs the same airtime
// whichever client sends it.
//
// One difference: the mobile app's Full tier allows 4 MB. We send an
// attachment as a single-segment Resource (multi-segment is not implemented,
// see CLAUDE.md), and a segment holds at most MAX_EFFICIENT_SIZE bytes
// (SPEC §10.2), so Full stops below that, leaving room for the LXMF
// envelope and a caption.

// RNS Resource.MAX_EFFICIENT_SIZE: the largest single-segment Resource.
export const MAX_SINGLE_RESOURCE = 1024 * 1024 - 1;

const KB = 1024;

export const IMAGE_TIERS = [
  { id: 'full',   label: 'Full',   budget: 1000 * KB,
    steps: [[2560, 92], [2560, 80], [2048, 75], [1600, 70], [1280, 60]] },
  { id: 'medium', label: 'Medium', budget: 500 * KB,
    steps: [[1600, 80], [1280, 70], [1024, 60], [1024, 45]] },
  { id: 'small',  label: 'Small',  budget: 100 * KB,
    steps: [[1024, 70], [768, 55], [640, 45], [512, 35]] },
  { id: 'micro',  label: 'Micro',  budget: 20 * KB,
    steps: [[512, 60], [512, 40], [384, 25]] },
];

export function tierBudgetLabel(tier) {
  return tier.budget >= 1000 * KB ? `${Math.round(tier.budget / (KB * KB))} MB` : `${tier.budget / KB} KB`;
}

// Width and height that fit within maxDim on the longer side, keeping the
// aspect ratio. Never enlarges.
export function fitWithin(width, height, maxDim) {
  if (width <= maxDim && height <= maxDim) return { width, height };
  const ratio = maxDim / Math.max(width, height);
  return { width: Math.max(1, Math.floor(width * ratio)), height: Math.max(1, Math.floor(height * ratio)) };
}

// Walk the tier's ladder and return the first encoding within its budget, or
// null if even the last rung is too big. encode(width, height, quality 0-100)
// resolves to a Blob (anything with .size).
export async function compressToTier(width, height, tier, encode) {
  for (const [maxDim, quality] of tier.steps) {
    const size = fitWithin(width, height, maxDim);
    const blob = await encode(size.width, size.height, quality);
    if (blob && blob.size <= tier.budget) return { blob, ...size, quality };
  }
  return null;
}

// Ask which tier to use. Resolves to a tier, or null if the dialog was
// cancelled. Expects the #image-quality-modal markup in index.html.
export function chooseImageTier({ name = '' } = {}) {
  const overlay = document.getElementById('image-quality-modal');
  const list = document.getElementById('image-quality-options');
  const cancelButton = document.getElementById('image-quality-cancel');
  // A tab can briefly have cached, older HTML during a static-site update.
  if (!overlay || !list || !cancelButton) return Promise.resolve(IMAGE_TIERS[IMAGE_TIERS.length - 1]);
  const previousFocus = document.activeElement;
  document.getElementById('image-quality-name').textContent = name;

  return new Promise((resolve) => {
    const finish = (tier) => {
      overlay.classList.add('hidden');
      overlay.removeEventListener('click', onOverlay);
      overlay.removeEventListener('keydown', onKey);
      cancelButton.removeEventListener('click', onCancel);
      list.replaceChildren();
      previousFocus?.focus?.();
      resolve(tier);
    };
    const onCancel = () => finish(null);
    const onOverlay = (e) => { if (e.target === overlay) finish(null); };
    const onKey = (e) => {
      if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); finish(null); return; }
      if (e.key !== 'Tab') return;
      const focusable = [...overlay.querySelectorAll('button')];
      const first = focusable[0], last = focusable[focusable.length - 1];
      if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
      else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
    };

    list.replaceChildren(...IMAGE_TIERS.map((tier) => {
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'image-quality-option';
      const label = document.createElement('span');
      label.className = 'image-quality-label';
      label.textContent = tier.label;
      const budget = document.createElement('span');
      budget.className = 'image-quality-budget';
      budget.textContent = `up to ${tierBudgetLabel(tier)}`;
      button.append(label, budget);
      button.addEventListener('click', () => finish(tier));
      return button;
    }));

    overlay.addEventListener('click', onOverlay);
    overlay.addEventListener('keydown', onKey);
    cancelButton.addEventListener('click', onCancel);
    overlay.classList.remove('hidden');
    // Micro is the radio-friendly choice, so it has focus: Enter sends small.
    list.lastElementChild?.focus();
  });
}
