// quick live probe through the built dist
import('file://' + process.cwd().replace(/\\\\/g, '/') + '/dist/modules/agent/routes.js').then(m => {
  console.log('KB4577586 size=', JSON.stringify(m.msuSizeForKb('4577586')));
  console.log('KB5066587 size=', JSON.stringify(m.msuSizeForKb('5066587')));
  console.log('KB0000000 size=', JSON.stringify(m.msuSizeForKb('0000000')));
}).catch(e => console.error('ERR ' + e.message));
