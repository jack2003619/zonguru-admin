/* Sweet admin button feedback — no spinner and no request interception. */
(function(){'use strict';if(window.__sweetAdminPressInstalled)return;window.__sweetAdminPressInstalled=true;
document.addEventListener('click',function(e){var b=e.target&&e.target.closest?e.target.closest('button'):null;if(!b||b.disabled)return;b.classList.remove('sweet-clicked');void b.offsetWidth;b.classList.add('sweet-clicked');window.setTimeout(function(){b.classList.remove('sweet-clicked')},360)},true);
})();
