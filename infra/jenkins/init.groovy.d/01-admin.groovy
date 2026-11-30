// Crea el usuario administrador de Jenkins al primer inicio
import jenkins.model.*
import hudson.security.*
def j = Jenkins.get()
if (!(j.getSecurityRealm() instanceof HudsonPrivateSecurityRealm)) {
  def realm = new HudsonPrivateSecurityRealm(false)
  realm.createAccount(System.getenv('JENKINS_ADMIN_USER') ?: 'admin',
                      System.getenv('JENKINS_ADMIN_PASSWORD') ?: 'CambiaEsto.2026')
  j.setSecurityRealm(realm)
  def auth = new FullControlOnceLoggedInAuthorizationStrategy()
  auth.setAllowAnonymousRead(false)
  j.setAuthorizationStrategy(auth)
  j.save()
}
