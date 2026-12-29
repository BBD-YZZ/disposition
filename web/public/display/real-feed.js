/* 真实数据桥：父页（/battle）轮询后端后，通过 postMessage 把归一化模型下发到
   主题静态页。主题页通过 window.RealFeed.on(cb) 订阅，data() 取最新快照。
   独立成文件是为了让 nebula.html / ion.html 共用同一套协议。 */
(function () {
  'use strict';
  var state = null;
  var subs = [];

  function fire() {
    for (var i = 0; i < subs.length; i++) {
      try { subs[i](state); } catch (err) { console.error('[RealFeed]', err); }
    }
    try { window.dispatchEvent(new CustomEvent('realdata', { detail: state })); } catch (e) { /* ignore */ }
  }

  window.RealFeed = {
    data: function () { return state; },
    on: function (cb) {
      if (typeof cb !== 'function') return function () {};
      subs.push(cb);
      // 已有数据时立即回放一次，避免主题先挂载、后收包时错过首帧。
      if (state) { try { cb(state); } catch (err) { console.error('[RealFeed]', err); } }
      return function () {
        var i = subs.indexOf(cb);
        if (i >= 0) subs.splice(i, 1);
      };
    }
  };

  window.addEventListener('message', function (e) {
    var d = e.data;
    if (!d || d.type !== 'real-data') return;
    state = d.model;
    fire();
  });

  // 告诉父页：主题已就绪，可以开始下发数据。
  try { parent.postMessage({ type: 'theme-ready' }, '*'); } catch (e) { /* ignore */ }
})();
