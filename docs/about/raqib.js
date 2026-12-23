// Each wide permission can be narrowed and given back, and the title block prints the grade again. Every grade is the one Raqib gave the whole account in that case.
(function () {
  'use strict';
  var net = document.querySelector('.net'), block = document.querySelector('.block'), say = document.querySelector('.net-say');
  var NAMES = ['shop-app', 'help-desk', 'log-keeper', 'site-deploy', 'night-backup'];
  var GRADES = {
    '00000': ['F', 43], '00001': ['D', 68], '00010': ['F', 51], '00011': ['C', 76], '00100': ['F', 51], '00101': ['C', 76], '00110': ['F', 59], '00111': ['B', 84],
    '01000': ['F', 51], '01001': ['C', 76], '01010': ['F', 59], '01011': ['B', 84], '01100': ['F', 59], '01101': ['B', 84], '01110': ['D', 67], '01111': ['A', 92],
    '10000': ['F', 51], '10001': ['C', 76], '10010': ['F', 59], '10011': ['B', 84], '10100': ['F', 59], '10101': ['B', 84], '10110': ['D', 67], '10111': ['A', 92],
    '11000': ['F', 59], '11001': ['B', 84], '11010': ['D', 67], '11011': ['A', 92], '11100': ['D', 67], '11101': ['A', 92], '11110': ['C', 75], '11111': ['A', 100]
  };
  var left = JSON.parse(net.dataset.left);
  function all(q) { return [].slice.call(net.querySelectorAll(q)); }
  function narrow(n) { return net.classList.contains('cut-' + n); }
  function print() {
    var key = NAMES.map(function (n) { return narrow(n) ? '1' : '0'; }).join(''), g = GRADES[key], k = key.split('0').length - 1;
    block.querySelector('.g').textContent = g[0]; block.querySelector('.n').textContent = g[1]; block.querySelector('.k').textContent = left[k];
    say.textContent = net.dataset.say.replace('{g}', g[0]).replace('{n}', g[1]).replace('{k}', left[k]);
  }
  all('.edge button').forEach(function (b) {
    b.hidden = false;
    b.addEventListener('click', function () {
      var n = b.dataset.who, on = net.classList.toggle('cut-' + n);
      all('[data-of="' + n + '"]').forEach(function (x) { x.classList.toggle('cut', on); });
      b.textContent = on ? net.dataset.undo : net.dataset.does; print();
    });
  });
})();
