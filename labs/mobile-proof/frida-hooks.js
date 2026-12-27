Java.perform(function () {
  var Activity = Java.use('android.app.Activity');
  Activity.onResume.implementation = function () {
    console.log('[lab] onResume ' + this.getClass().getName());
    return this.onResume();
  };
});
