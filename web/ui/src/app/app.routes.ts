import { inject } from '@angular/core';
import { CanActivateFn, Router, Routes } from '@angular/router';
import { AuthService } from './services/auth.service';
import { LoginComponent } from './pages/login/login.component';
import { DashboardComponent } from './pages/dashboard/dashboard.component';
import { QueryLogComponent } from './pages/query-log/query-log.component';
import { ZonesComponent } from './pages/zones/zones.component';
import { FilteringComponent } from './pages/filtering/filtering.component';
import { ClientsComponent } from './pages/clients/clients.component';
import { UpstreamsComponent } from './pages/upstreams/upstreams.component';
import { ClusterComponent } from './pages/cluster/cluster.component';
import { SettingsComponent } from './pages/settings/settings.component';

const authGuard: CanActivateFn = () => {
  const auth = inject(AuthService);
  const router = inject(Router);
  if (auth.isAuthenticated()) return true;
  return router.createUrlTree(['/login']);
};

export const routes: Routes = [
  { path: 'login', component: LoginComponent },
  { path: '', redirectTo: 'dashboard', pathMatch: 'full' },
  { path: 'dashboard', component: DashboardComponent, canActivate: [authGuard] },
  { path: 'query-log', component: QueryLogComponent, canActivate: [authGuard] },
  { path: 'zones', component: ZonesComponent, canActivate: [authGuard] },
  { path: 'filtering', component: FilteringComponent, canActivate: [authGuard] },
  { path: 'clients', component: ClientsComponent, canActivate: [authGuard] },
  { path: 'upstreams', component: UpstreamsComponent, canActivate: [authGuard] },
  { path: 'cluster', component: ClusterComponent, canActivate: [authGuard] },
  { path: 'settings', component: SettingsComponent, canActivate: [authGuard] },
  { path: '**', redirectTo: 'dashboard' },
];
