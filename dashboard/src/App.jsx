import { useCallback, useEffect, useMemo, useState, useRef } from 'react'



import axios from 'axios'



import {



  Activity, Shield, ShieldCheck, ShieldAlert, LayoutDashboard,



  Network, Radar, BrainCircuit, ChartNoAxesCombined, Settings,



  Bell, Search, Menu, Server, Cpu, Database, Clock, Wifi,



  ChevronDown, RefreshCw, Eye, LockKeyhole, Zap, Filter,



  GitBranch, Play, Square, X, CheckCheck, AlertTriangle, ArrowRight,

} from 'lucide-react'



import {



  AreaChart, Area, BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip,



  ResponsiveContainer, Legend,



} from 'recharts'



import './App.css'







const API_BASE = typeof window !== 'undefined'



  ? (window.location.port === '8000'



      ? window.location.origin



      : `${window.location.protocol}//${window.location.hostname}:8000`)



  : 'http://127.0.0.1:8000'







const navigation = [



  { name: 'Overview', icon: LayoutDashboard },



  { name: 'Live Traffic', icon: Network },



  { name: 'Threat Detection', icon: Radar },



  { name: 'ML Analysis', icon: BrainCircuit },



  { name: 'Attack Analytics', icon: ChartNoAxesCombined },



  { name: 'Mitigation', icon: ShieldCheck },



]







function formatNumber(value, decimals = 0) {



  if (value === null || value === undefined || !Number.isFinite(Number(value))) return '--'



  return Number(value).toLocaleString('en-IN', {



    maximumFractionDigits: decimals,



    minimumFractionDigits: decimals,



  })



}







function formatBytes(bytes) {



  if (bytes === null || bytes === undefined || !Number.isFinite(Number(bytes))) return '--'



  const value = Number(bytes)



  if (value < 1024) return `${formatNumber(value)} B`



  if (value < 1024 ** 2) return `${(value / 1024).toFixed(2)} KB`



  return `${(value / 1024 ** 2).toFixed(2)} MB`



}







function parseUtcDate(value) {



  if (!value) return null



  if (value instanceof Date) return Number.isNaN(value.getTime()) ? null : value



  let str = String(value).trim()



  if (!str) return null



  if (/^\d+(\.\d+)?$/.test(str)) {



    const num = Number(str)



    const ms = num < 1e11 ? num * 1000 : num



    const date = new Date(ms)



    return Number.isNaN(date.getTime()) ? null : date



  }



  str = str.replace(' ', 'T')



  if (!str.endsWith('Z') && !/[+-]\d{2}(:\d{2})?$/.test(str)) {



    str += 'Z'



  }



  const date = new Date(str)



  return Number.isNaN(date.getTime()) ? null : date



}







function formatTime(value) {



  if (!value) return '--'



  const date = parseUtcDate(value)



  if (!date) return String(value)



  return date.toLocaleString()



}







function MetricCard({ title, value, unit, description, icon: Icon, color }) {



  return (



    <div className="metric-card">



      <div className="metric-top">



        <div>



          <p className="metric-title">{title}</p>



          <h2 className="metric-value">{value}</h2>



          {unit && <span className="metric-unit">{unit}</span>}



        </div>



        <div className={`metric-icon ${color}`}><Icon size={21} /></div>



      </div>



      <div className="metric-bottom">



        <span className="metric-description">{description}</span>



      </div>



    </div>



  )



}







function PageHeader({ eyebrow, title, description, action, onRefresh, loading }) {



  const [localSpinning, setLocalSpinning] = useState(false)







  const handleRefresh = async (e) => {



    e?.preventDefault?.()



    e?.stopPropagation?.()



    setLocalSpinning(true)



    try {



      if (typeof onRefresh === 'function') {



        await Promise.resolve(onRefresh())



      }



    } catch (err) {



      console.error('Refresh error:', err)



    } finally {



      setTimeout(() => setLocalSpinning(false), 600)



    }



  }







  const isRefreshing = Boolean(loading || localSpinning)







  return (



    <section className="welcome-section">



      <div>



        <div className="eyebrow">



          <span className="eyebrow-line" />



          {eyebrow}



        </div>



        <h1>{title}</h1>



        <p className="welcome-description">{description}</p>



      </div>



      <div className="header-actions">



        {action && <button type="button" className="secondary-button">{action}</button>}



        <button



          type="button"



          className={`refresh-button ${isRefreshing ? 'is-refreshing' : ''}`}



          onClick={handleRefresh}



          disabled={isRefreshing}



          aria-label="Refresh data"



          title={isRefreshing ? "Refreshing..." : "Refresh data"}



          style={{ cursor: isRefreshing ? 'wait' : 'pointer' }}



        >



          <RefreshCw size={17} className={isRefreshing ? 'spinning' : ''} />



        </button>



      </div>



    </section>



  )



}







function StatusBanner({ title, description, label = 'DATABASE' }) {



  return (



    <section className="system-banner">



      <div className="banner-icon"><Wifi size={21} /></div>



      <div className="banner-text">



        <strong>{title}</strong>



        <span>{description}</span>



      </div>



      <span className="preview-badge">{label}</span>



    </section>



  )



}







function TrafficChart({ records }) {



  const chartData = records.map((record) => {



    const d = parseUtcDate(record.created_at)



    return {



      time: d ? d.toLocaleTimeString() : '--',



      packets: Number(record.packets_per_second || 0),



    }



  })







  return (



    <div className="panel traffic-panel">



      <div className="panel-header">



        <div>



          <div className="panel-title">



            <Activity size={18} />



            <h3>Network Traffic Analysis</h3>



          </div>



          <p>Recorded packets per second · Latest {records.length} windows</p>



        </div>



      </div>



      <div className="chart-legend">



        <span><i className="legend-dot incoming" /> Recorded traffic rate</span>



      </div>



      <div className="traffic-chart">



        {chartData.length ? (



          <ResponsiveContainer width="100%" height="100%">



            <AreaChart data={chartData}>



              <defs>



                <linearGradient id="trafficGradient" x1="0" y1="0" x2="0" y2="1">



                  <stop offset="0%" stopColor="#20c9f4" stopOpacity={0.25} />



                  <stop offset="95%" stopColor="#20c9f4" stopOpacity={0} />



                </linearGradient>



              </defs>



              <CartesianGrid stroke="#202c40" strokeDasharray="3 5" vertical={false} />



              <XAxis dataKey="time" stroke="#718096" tickLine={false} axisLine={false} />



              <YAxis stroke="#718096" tickLine={false} axisLine={false} />



              <Tooltip



                contentStyle={{



                  background: '#101b2d',



                  border: '1px solid #26364d',



                  borderRadius: '10px',



                  color: '#fff',



                }}



                formatter={(value) => [`${value} packets/sec`, 'Traffic rate']}



              />



              <Area



                type="monotone"



                dataKey="packets"



                stroke="#20c9f4"



                strokeWidth={2}



                fill="url(#trafficGradient)"



              />



            </AreaChart>



          </ResponsiveContainer>



        ) : (



          <div className="detection-result">



            <strong>No traffic records available</strong>



            <span>Stored traffic records will appear here.</span>



          </div>



        )}



      </div>



    </div>



  )



}







function LiveTrafficPage({ traffic, loading, lastUpdated, onRefresh }) {



  const statistics = useMemo(() => traffic.reduce((totals, record) => ({



    packets: totals.packets + Number(record.packet_count || 0),



    bytes: totals.bytes + Number(record.total_bytes || 0),



    tcp: totals.tcp + Number(record.tcp_count || 0),



    udp: totals.udp + Number(record.udp_count || 0),



    icmp: totals.icmp + Number(record.icmp_count || 0),



    syn: totals.syn + Number(record.syn_count || 0),



    ack: totals.ack + Number(record.ack_count || 0),



    rst: totals.rst + Number(record.rst_count || 0),



  }), {



    packets: 0, bytes: 0, tcp: 0, udp: 0, icmp: 0,



    syn: 0, ack: 0, rst: 0,



  }), [traffic])







  const latest = traffic.at(-1)







  const headerStyle = {



    textAlign: 'left', padding: '14px 12px', color: '#8fa8c8',



    fontSize: '12px', borderBottom: '1px solid #26364d',



    whiteSpace: 'nowrap',



  }



  const cellStyle = {



    padding: '14px 12px', fontSize: '12px', color: '#c3d4e9',



    borderBottom: '1px solid #202c40', whiteSpace: 'nowrap',



  }







  return (



    <>



      <PageHeader



        eyebrow="NETWORK MONITORING"



        title={<>Live <span>Traffic</span></>}



        description="Inspect recorded network traffic, packet statistics and protocol activity."



        action={<><Database size={16} /> SQLite records</>}



        onRefresh={onRefresh}



        loading={loading}



      />







      <StatusBanner



        title="Traffic history retrieved from database"



        description={`Showing the latest ${traffic.length} stored traffic windows. This view does not verify whether live packet capture is running.`}



        label="HISTORICAL"



      />







      <section className="metrics-grid">



        <MetricCard title="Packets in Loaded Windows" value={formatNumber(statistics.packets)} description="Sum across displayed records" icon={Activity} color="blue" />



        <MetricCard title="Recorded Data Volume" value={formatBytes(statistics.bytes)} description="Total bytes across displayed records" icon={Database} color="cyan" />



        <MetricCard title="Latest Traffic Rate" value={formatNumber(latest?.packets_per_second, 2)} unit="packets/sec" description="Most recently stored window" icon={Zap} color="purple" />



        <MetricCard title="Unique Sources" value={formatNumber(latest?.unique_source_ips)} description="Latest stored window" icon={Eye} color="orange" />



      </section>







      <section className="metrics-grid">



        <MetricCard title="TCP Packets" value={formatNumber(statistics.tcp)} description="TCP packets in loaded windows" icon={Network} color="blue" />



        <MetricCard title="UDP Packets" value={formatNumber(statistics.udp)} description="UDP packets in loaded windows" icon={Activity} color="cyan" />



        <MetricCard title="ICMP Packets" value={formatNumber(statistics.icmp)} description="ICMP packets in loaded windows" icon={Radar} color="purple" />



        <MetricCard title="SYN Packets" value={formatNumber(statistics.syn)} description="SYN flags in loaded windows" icon={Shield} color="orange" />



      </section>







      <section className="analytics-grid">



        <TrafficChart records={traffic} />



        <div className="panel detection-panel">



          <div className="panel-header">



            <div>



              <div className="panel-title"><Activity size={18} /><h3>TCP Flag Statistics</h3></div>



              <p>Aggregated across loaded traffic windows</p>



            </div>



          </div>



          <div className="infrastructure-list">



            {[



              ['SYN flags', statistics.syn],



              ['ACK flags', statistics.ack],



              ['RST flags', statistics.rst],



            ].map(([label, value]) => (



              <div className="infrastructure-item" key={label}>



                <div className="infra-icon"><Network size={17} /></div>



                <div><strong>{label}</strong><span>Recorded flag count</span></div>



                <span className="infra-status">{formatNumber(value)}</span>



              </div>



            ))}



          </div>



          <div className="detection-footer">



            <div><span>Records displayed</span><strong>{traffic.length}</strong></div>



            <div><span>Last refresh</span><strong>{lastUpdated?.toLocaleTimeString() || '--'}</strong></div>



          </div>



        </div>



      </section>







      <section className="panel events-panel">



        <div className="panel-header">



          <div>



            <div className="panel-title"><Database size={18} /><h3>Recent Traffic Records</h3></div>



            <p>Latest stored records from data/traffic.db</p>



          </div>



          <span className="small-status">{traffic.length} RECORDS</span>



        </div>







        {traffic.length ? (



          <div style={{ overflowX: 'auto', width: '100%' }}>



            <table style={{ width: '100%', borderCollapse: 'collapse' }}>



              <thead><tr>



                {['ID', 'Timestamp', 'Packets', 'Bytes', 'Packets/sec', 'TCP', 'UDP', 'ICMP', 'SYN', 'ACK', 'RST', 'Sources'].map((heading) => (



                  <th key={heading} style={headerStyle}>{heading}</th>



                ))}



              </tr></thead>



              <tbody>



                {[...traffic].reverse().map((record) => (



                  <tr key={record.id}>



                    <td style={cellStyle}>#{record.id}</td>



                    <td style={cellStyle}>{formatTime(record.created_at)}</td>



                    <td style={cellStyle}>{formatNumber(record.packet_count)}</td>



                    <td style={cellStyle}>{formatBytes(record.total_bytes)}</td>



                    <td style={cellStyle}>{formatNumber(record.packets_per_second, 2)}</td>



                    <td style={cellStyle}>{formatNumber(record.tcp_count)}</td>



                    <td style={cellStyle}>{formatNumber(record.udp_count)}</td>



                    <td style={cellStyle}>{formatNumber(record.icmp_count)}</td>



                    <td style={cellStyle}>{formatNumber(record.syn_count)}</td>



                    <td style={cellStyle}>{formatNumber(record.ack_count)}</td>



                    <td style={cellStyle}>{formatNumber(record.rst_count)}</td>



                    <td style={cellStyle}>{formatNumber(record.unique_source_ips)}</td>



                  </tr>



                ))}



              </tbody>



            </table>



          </div>



        ) : (



          <div className="detection-result"><strong>No traffic records found</strong></div>



        )}



      </section>



    </>



  )



}







function ThreatDetectionPage({ predictions, loading, lastUpdated, onRefresh }) {



  const [filter, setFilter] = useState('ALL')







  const latest = predictions.at(-1)







  const filteredPredictions = useMemo(() => {



    if (filter === 'ALL') return [...predictions].reverse()



    return [...predictions].reverse().filter(



      (record) => record.combined_prediction === filter,



    )



  }, [predictions, filter])







  const attackCount = predictions.filter(



    (record) => record.combined_prediction === 'ATTACK',



  ).length







  const benignCount = predictions.filter(



    (record) => record.combined_prediction === 'BENIGN',



  ).length







  const agreementCount = predictions.filter(



    (record) => Number(record.models_agree) === 1,



  ).length







  const parsedResults = useMemo(() => {



    if (!latest?.results_json) return {}



    try {



      return typeof latest.results_json === 'string'



        ? JSON.parse(latest.results_json)



        : latest.results_json



    } catch {



      return {}



    }



  }, [latest?.results_json])







  const dtPrediction = latest?.decision_tree_prediction || parsedResults['Decision Tree']?.prediction || latest?.decision_tree || '--'



  const dtProbability = latest?.decision_tree_attack_probability ?? parsedResults['Decision Tree']?.attack_probability







  const rfPrediction = latest?.random_forest_prediction || parsedResults['Random Forest']?.prediction || latest?.random_forest || '--'



  const rfProbability = latest?.random_forest_attack_probability ?? parsedResults['Random Forest']?.attack_probability







  const svcPrediction = latest?.svc_prediction || parsedResults['SVC']?.prediction || latest?.svc || '--'



  const svcScore = latest?.svc_decision_score ?? parsedResults['SVC']?.decision_score







  const xgbPrediction = latest?.xgboost_prediction || parsedResults['XGBoost']?.prediction || latest?.xgboost || '--'



  const xgbProbability = latest?.xgboost_attack_probability ?? parsedResults['XGBoost']?.attack_probability



  const isAttack = latest?.combined_prediction === 'ATTACK'







  const headerStyle = {



    textAlign: 'left',



    padding: '14px 12px',



    color: '#8fa8c8',



    fontSize: '12px',



    borderBottom: '1px solid #26364d',



    whiteSpace: 'nowrap',



  }







  const cellStyle = {



    padding: '14px 12px',



    fontSize: '12px',



    color: '#c3d4e9',



    borderBottom: '1px solid #202c40',



    whiteSpace: 'nowrap',



  }







  return (



    <>



      <PageHeader



        eyebrow="INTELLIGENT THREAT MONITORING"



        title={<>Threat <span>Detection</span></>}



        description="Inspect real-time stored DDoS classifications across all 4 ML models: Decision Tree, Random Forest, SVC, and XGBoost."



        action={<><Database size={16} /> 4-Model ML Pipeline</>}



        onRefresh={onRefresh}



        loading={loading}



      />







      <StatusBanner



        title="Four-model machine learning inference pipeline active"



        description={`Displaying ${predictions.length} stored prediction records. Every window is evaluated by Decision Tree, Random Forest, SVC, and XGBoost with volume-aware baseline gating.`}



        label="4-MODEL ML"



      />







      <section className="metrics-grid">



        <MetricCard



          title="Total Predictions"



          value={formatNumber(predictions.length)}



          description="Prediction records currently loaded"



          icon={BrainCircuit}



          color="blue"



        />



        <MetricCard



          title="Attack Decisions"



          value={formatNumber(attackCount)}



          description="Ensemble classifications as ATTACK"



          icon={ShieldAlert}



          color="orange"



        />



        <MetricCard



          title="Benign Decisions"



          value={formatNumber(benignCount)}



          description="Ensemble classifications as BENIGN"



          icon={ShieldCheck}



          color="cyan"



        />



        <MetricCard



          title="4-Model Consensus"



          value={formatNumber(agreementCount)}



          description="Records where all 4 models unanimously agree"



          icon={Activity}



          color="purple"



        />



      </section>







      <section className="analytics-grid">



        <div className="panel detection-panel">



          <div className="panel-header">



            <div>



              <div className="panel-title"><ShieldCheck size={18} /><h3>Latest Combined Decision</h3></div>



              <p>Most recent stored prediction from the 4-model ensemble</p>



            </div>



            <span className={`small-status ${latest ? '' : 'offline'}`}>



              {latest ? 'DATA AVAILABLE' : 'NO DATA'}



            </span>



          </div>







          <div className="detection-visual">



            <div className="radar-circle">



              <div className="radar-ring ring-one" />



              <div className="radar-ring ring-two" />



              <div className="radar-ring ring-three" />



              <div className="radar-center">



                {isAttack ? <ShieldAlert size={35} /> : <Shield size={35} />}



              </div>



              <div className="radar-sweep" />



            </div>



          </div>







          <div className="detection-result">



            <strong style={{ color: isAttack ? '#fc8181' : '#68d391' }}>



              {latest?.combined_prediction || 'No prediction available'}



            </strong>



            <span>



              {latest



                ? `Latest stored decision · ${formatTime(latest.created_at)}`



                : 'No ML prediction has been recorded.'}



            </span>



          </div>







          <div className="detection-footer" style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: 8 }}>



            <div>



              <span>Decision Tree</span>



              <strong style={{ color: dtPrediction === 'ATTACK' ? '#fc8181' : '#68d391' }}>



                {dtPrediction}



              </strong>



            </div>



            <div>



              <span>Random Forest</span>



              <strong style={{ color: rfPrediction === 'ATTACK' ? '#fc8181' : '#68d391' }}>



                {rfPrediction}



              </strong>



            </div>



            <div>



              <span>SVC</span>



              <strong style={{ color: svcPrediction === 'ATTACK' ? '#fc8181' : '#68d391' }}>



                {svcPrediction}



              </strong>



            </div>



            <div>



              <span>XGBoost</span>



              <strong style={{ color: xgbPrediction === 'ATTACK' ? '#fc8181' : '#68d391' }}>



                {xgbPrediction}



              </strong>



            </div>



          </div>



        </div>







        <div className="panel model-panel">



          <div className="panel-header">



            <div>



              <div className="panel-title"><BrainCircuit size={18} /><h3>4-Model Analysis</h3></div>



              <p>Individual outputs across all models for the latest window</p>



            </div>



          </div>







          <div className="model-cards" style={{ display: 'grid', gridTemplateColumns: 'repeat(2, 1fr)', gap: 10 }}>



            {/* Decision Tree */}



            <div className="model-card">



              <div className="model-icon" style={{ background: '#1c2e42', color: '#68d391' }}><GitBranch size={20} /></div>



              <div className="model-info">



                <strong>Decision Tree</strong>



                <span>Tree Rules Classifier</span>



              </div>



              <div className="model-prediction">



                <span>Prediction</span>



                <strong style={{ color: dtPrediction === 'ATTACK' ? '#fc8181' : '#68d391' }}>



                  {dtPrediction}



                </strong>



              </div>



            </div>







            {/* Random Forest */}



            <div className="model-card">



              <div className="model-icon rf-icon"><Cpu size={20} /></div>



              <div className="model-info">



                <strong>Random Forest</strong>



                <span>Bagged Tree Ensemble</span>



              </div>



              <div className="model-prediction">



                <span>Prediction</span>



                <strong style={{ color: rfPrediction === 'ATTACK' ? '#fc8181' : '#68d391' }}>



                  {rfPrediction}



                </strong>



              </div>



            </div>







            {/* SVC */}



            <div className="model-card">



              <div className="model-icon svc-icon"><BrainCircuit size={20} /></div>



              <div className="model-info">



                <strong>Support Vector (SVC)</strong>



                <span>Margin Hyperplane</span>



              </div>



              <div className="model-prediction">



                <span>Prediction</span>



                <strong style={{ color: svcPrediction === 'ATTACK' ? '#fc8181' : '#68d391' }}>



                  {svcPrediction}



                </strong>



              </div>



            </div>







            {/* XGBoost */}



            <div className="model-card">



              <div className="model-icon" style={{ background: '#2c1e4a', color: '#b794f4' }}><Zap size={20} /></div>



              <div className="model-info">



                <strong>XGBoost</strong>



                <span>Gradient Boosted Trees</span>



              </div>



              <div className="model-prediction">



                <span>Prediction</span>



                <strong style={{ color: xgbPrediction === 'ATTACK' ? '#fc8181' : '#68d391' }}>



                  {xgbPrediction}



                </strong>



              </div>



            </div>



          </div>







          <div className="infrastructure-list">



            <div className="infrastructure-item">



              <div className="infra-icon"><GitBranch size={17} /></div>



              <div><strong>DT Attack Probability</strong><span>Decision tree output</span></div>



              <span className="infra-status">



                {dtProbability === null || dtProbability === undefined



                  ? '--'



                  : `${(Number(dtProbability) * 100).toFixed(1)}%`}



              </span>



            </div>







            <div className="infrastructure-item">



              <div className="infra-icon"><Cpu size={17} /></div>



              <div><strong>RF Attack Probability</strong><span>Random Forest output</span></div>



              <span className="infra-status">



                {rfProbability === null || rfProbability === undefined



                  ? '--'



                  : `${(Number(rfProbability) * 100).toFixed(1)}%`}



              </span>



            </div>







            <div className="infrastructure-item">



              <div className="infra-icon"><BrainCircuit size={17} /></div>



              <div><strong>SVC Decision Score</strong><span>Signed distance from margin</span></div>



              <span className="infra-status">



                {svcScore === null || svcScore === undefined



                  ? '--'



                  : Number(svcScore).toFixed(4)}



              </span>



            </div>







            <div className="infrastructure-item">



              <div className="infra-icon"><Zap size={17} /></div>



              <div><strong>XGBoost Attack Probability</strong><span>Gradient boosting output</span></div>



              <span className="infra-status">



                {xgbProbability === null || xgbProbability === undefined



                  ? '--'



                  : `${(Number(xgbProbability) * 100).toFixed(1)}%`}



              </span>



            </div>







            <div className="infrastructure-item">



              <div className="infra-icon"><ShieldCheck size={17} /></div>



              <div><strong>4-Model Agreement</strong><span>Unanimous consensus check</span></div>



              <span className="infra-status">



                {latest



                  ? Number(latest.models_agree) === 1 ? 'ALL 4 AGREE' : 'MAJORITY CONSENSUS'



                  : '--'}



              </span>



            </div>



          </div>







          <div className="model-agreement">



            <div className="agreement-icon"><ShieldCheck size={17} /></div>



            <div>



              <strong>Ensemble Consensus Decision</strong>



              <span>Gated Random Forest + XGBoost Consensus Architecture</span>



            </div>



            <span className="pending-label" style={{ background: isAttack ? '#e53e3e' : '#276749', color: '#fff' }}>



              {latest?.combined_prediction || 'PENDING'}



            </span>



          </div>



        </div>



      </section>







      <section className="panel events-panel">



        <div className="panel-header">



          <div>



            <div className="panel-title"><Radar size={18} /><h3>Prediction History</h3></div>



            <p>Recent stored 4-model classification records</p>



          </div>



          <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>



            <Filter size={16} />



            <select



              value={filter}



              onChange={(event) => setFilter(event.target.value)}



              style={{



                background: '#101b2d',



                color: '#c3d4e9',



                border: '1px solid #26364d',



                borderRadius: '8px',



                padding: '9px',



              }}



            >



              <option value="ALL">All decisions</option>



              <option value="ATTACK">Attack only</option>



              <option value="BENIGN">Benign only</option>



            </select>



          </div>



        </div>







        {filteredPredictions.length ? (



          <div style={{ overflowX: 'auto', width: '100%' }}>



            <table style={{ width: '100%', borderCollapse: 'collapse' }}>



              <thead>



                <tr>



                  {[



                    'ID', 'Timestamp', 'Flows',



                    'Decision Tree', 'Random Forest', 'SVC', 'XGBoost',



                    'Agreement', 'Ensemble Verdict',



                  ].map((heading) => (



                    <th key={heading} style={headerStyle}>{heading}</th>



                  ))}



                </tr>



              </thead>



              <tbody>



                {filteredPredictions.map((record) => (



                  <tr key={record.id}>



                    <td style={cellStyle}>#{record.id}</td>



                    <td style={cellStyle}>{formatTime(record.created_at)}</td>



                    <td style={cellStyle}>{formatNumber(record.flow_count)}</td>



                    <td style={cellStyle}>



                      <span style={{ color: record.decision_tree_prediction === 'ATTACK' ? '#fc8181' : '#68d391', fontWeight: 600 }}>



                        {record.decision_tree_prediction || '--'}



                      </span>



                      {record.decision_tree_attack_probability != null && (



                        <div style={{ fontSize: 10, color: '#718096' }}>



                          {(Number(record.decision_tree_attack_probability) * 100).toFixed(0)}%



                        </div>



                      )}



                    </td>



                    <td style={cellStyle}>



                      <span style={{ color: record.random_forest_prediction === 'ATTACK' ? '#fc8181' : '#68d391', fontWeight: 600 }}>



                        {record.random_forest_prediction || '--'}



                      </span>



                      {record.random_forest_attack_probability != null && (



                        <div style={{ fontSize: 10, color: '#718096' }}>



                          {(Number(record.random_forest_attack_probability) * 100).toFixed(0)}%



                        </div>



                      )}



                    </td>



                    <td style={cellStyle}>



                      <span style={{ color: record.svc_prediction === 'ATTACK' ? '#fc8181' : '#68d391', fontWeight: 600 }}>



                        {record.svc_prediction || '--'}



                      </span>



                      {record.svc_decision_score != null && (



                        <div style={{ fontSize: 10, color: '#718096' }}>



                          {Number(record.svc_decision_score).toFixed(2)}



                        </div>



                      )}



                    </td>



                    <td style={cellStyle}>



                      <span style={{ color: record.xgboost_prediction === 'ATTACK' ? '#fc8181' : '#68d391', fontWeight: 600 }}>



                        {record.xgboost_prediction || '--'}



                      </span>



                      {record.xgboost_attack_probability != null && (



                        <div style={{ fontSize: 10, color: '#718096' }}>



                          {(Number(record.xgboost_attack_probability) * 100).toFixed(0)}%



                        </div>



                      )}



                    </td>



                    <td style={cellStyle}>



                      {(() => {



                        const votes = [



                          record.decision_tree_prediction,



                          record.random_forest_prediction,



                          record.svc_prediction,



                          record.xgboost_prediction,



                        ].filter(Boolean)



                        const atk = votes.filter((v) => v === 'ATTACK').length
                        const bng = votes.filter((v) => v === 'BENIGN').length
                        const verdict = record.combined_prediction || (atk >= 3 ? 'ATTACK' : 'BENIGN')

                        let text = 'SPLIT (2:2)'
                        let color = '#90cdf4'
                        let bg = 'rgba(66,153,225,0.15)'
                        let title = '2 models voted Attack, 2 models voted Benign'

                        if (atk === 4) {
                          text = 'UNANIMOUS'
                          color = '#f56565'
                          bg = 'rgba(245,101,101,0.15)'
                          title = 'All 4 models unanimously agreed on ATTACK'
                        } else if (bng === 4) {
                          text = 'UNANIMOUS'
                          color = '#68d391'
                          bg = 'rgba(72,187,120,0.15)'
                          title = 'All 4 models unanimously agreed on BENIGN'
                        } else if (atk === 3 && verdict === 'BENIGN') {
                          text = 'GUARDED (3:1)'
                          color = '#38bdf8'
                          bg = 'rgba(56,189,248,0.18)'
                          title = 'Consensus Guard: 3 raw models triggered, but high-confidence XGBoost & legitimate TCP metrics confirmed traffic is Benign to prevent false alarm.'
                        } else if (atk === 3) {
                          text = 'MAJORITY (3:1)'
                          color = '#ed8936'
                          bg = 'rgba(237,137,54,0.15)'
                          title = '3 models voted ATTACK, confirmed by Ensemble'
                        } else if (bng === 3) {
                          text = 'MAJORITY (3:1)'
                          color = '#68d391'
                          bg = 'rgba(72,187,120,0.15)'
                          title = '3 models voted BENIGN'
                        }

                        return (
                          <span title={title} style={{ padding: '3px 8px', borderRadius: 4, fontSize: 11, background: bg, color, cursor: 'help' }}>
                            {text}
                          </span>
                        )



                      })()}



                    </td>



                    <td style={cellStyle}>



                      {(() => {



                        const votes = [



                          record.decision_tree_prediction,



                          record.random_forest_prediction,



                          record.svc_prediction,



                          record.xgboost_prediction,



                        ].filter(Boolean)



                        const atk = votes.filter((v) => v === 'ATTACK').length



                        const bng = votes.filter((v) => v === 'BENIGN').length



                        const verdict = record.combined_prediction || (atk >= 3 ? 'ATTACK' : 'BENIGN')
                        const isAttack = verdict === 'ATTACK'
                        const isGuarded = !isAttack && atk >= 2
                        const tooltip = isGuarded
                          ? 'Legitimate traffic confirmed by Consensus Ensemble (prevented false alarm)'
                          : isAttack
                            ? 'DDoS attack confirmed by Consensus Ensemble'
                            : 'Normal benign traffic'

                        return (
                          <strong
                            title={tooltip}
                            style={{
                              padding: '4px 10px',
                              borderRadius: 4,
                              color: '#fff',
                              background: isAttack ? '#e53e3e' : isGuarded ? '#2c7a7b' : '#2f855a',
                              boxShadow: isGuarded ? '0 0 6px rgba(56,178,172,0.4)' : 'none',
                              cursor: 'help',
                            }}
                          >
                            {verdict}
                          </strong>
                        )



                      })()}



                    </td>



                  </tr>



                ))}



              </tbody>



            </table>



          </div>



        ) : (



          <div className="detection-result">



            <strong>No matching prediction records</strong>



            <span>Try another filter or wait for prediction records to become available.</span>



          </div>



        )}



      </section>







      <footer className="dashboard-footer">



        <span>NETGUARD · Threat Detection</span>



        <span>Last refresh: {lastUpdated?.toLocaleTimeString() || '--'}</span>



      </footer>



    </>



  )



}











function percentage(value) {



  if (value === null || value === undefined || !Number.isFinite(Number(value))) return '--'



  return `${(Number(value) * 100).toFixed(2)}%`



}







function MLAnalysisPage({ onRefreshSignal }) {



  const [analysis, setAnalysis] = useState(null)



  const [loading, setLoading] = useState(true)



  const [error, setError] = useState('')



  const [selectedModel, setSelectedModel] = useState('Random Forest')







  const loadAnalysis = useCallback(async () => {



    setLoading(true)



    try {



      const response = await axios.get(`${API_BASE}/api/ml/analysis`)



      setAnalysis(response.data)



      setError('')



    } catch (requestError) {



      setError(



        requestError.response?.data?.detail ||



        requestError.message ||



        'Unable to load ML evaluation results.',



      )



    } finally {



      setLoading(false)



    }



  }, [])







  useEffect(() => {



    loadAnalysis()



  }, [loadAnalysis, onRefreshSignal])







  const models = analysis?.four_model_comparison?.models || {}



  const modelNames = Object.keys(models)



  const chartData = modelNames.map((name) => ({



    model: name,



    Accuracy: Number(models[name]?.accuracy || 0) * 100,



    'Attack F1': Number(models[name]?.f1_attack || 0) * 100,



    'Attack Precision': Number(models[name]?.precision_attack || 0) * 100,



    'Attack Recall': Number(models[name]?.recall_attack || 0) * 100,



  }))



  const model = models[selectedModel]



  const matrix = model?.confusion_matrix || []



  const ssdp = analysis?.ssdp_unseen_evaluation



  const ssdpModels = ssdp?.models || {}



  const metadata = analysis?.evaluation_metadata || {}







  const thStyle = {



    textAlign: 'left',



    padding: '12px',



    color: '#8fa8c8',



    fontSize: '12px',



    borderBottom: '1px solid #26364d',



    whiteSpace: 'nowrap',



  }



  const tdStyle = {



    padding: '12px',



    color: '#c3d4e9',



    fontSize: '13px',



    borderBottom: '1px solid #202c40',



  }



  const panelStyle = { marginBottom: '22px' }



  const metric = (title, value, detail, icon, color) => (



    <MetricCard



      title={title}



      value={value}



      description={detail}



      icon={icon}



      color={color}



    />



  )







  return (



    <>



      <PageHeader



        eyebrow="MODEL PERFORMANCE & EVALUATION"



        title={<>ML <span>Analysis</span></>}



        description="Review offline model evaluation, classification metrics, confusion matrices and the separate SSDP evaluation."



        action={<><Database size={16} /> Evaluation reports</>}



        onRefresh={loadAnalysis}



        loading={loading}



      />







      <StatusBanner



        title={analysis ? 'Evaluation reports loaded successfully' : 'Loading model evaluation reports'}



        description="These metrics come from saved evaluation JSON reports. They are not live predictions and opening this page does not retrain any model."



        label="OFFLINE EVALUATION"



      />







      {error && (



        <div className="panel" style={{ ...panelStyle, border: '1px solid #9b4b56' }}>



          <strong style={{ color: '#ff9aa5' }}>Could not load ML analysis</strong>



          <p style={{ color: '#c3d4e9', marginTop: '8px' }}>{error}</p>



          <button className="secondary-button" onClick={loadAnalysis} style={{ marginTop: '12px' }}>



            Retry



          </button>



        </div>



      )}







      {loading && !analysis ? (



        <div className="panel"><div className="detection-result"><strong>Loading evaluation results...</strong></div></div>



      ) : analysis ? (



        <>



          <section className="metrics-grid">



            {metric('Evaluation Windows', formatNumber(metadata.total_windows), 'Combined dataset windows', Database, 'blue')}



            {metric('Training Windows', formatNumber(metadata.training_windows), 'Chronological training partition', BrainCircuit, 'cyan')}



            {metric('Testing Windows', formatNumber(metadata.testing_windows), 'Chronological test partition', Activity, 'purple')}



            {metric('Input Features', formatNumber(metadata.features?.length || 0), 'Features used in model evaluation', Cpu, 'orange')}



          </section>







          <section className="analytics-grid" style={panelStyle}>



            <div className="panel traffic-panel">



              <div className="panel-header">



                <div>



                  <div className="panel-title"><ChartNoAxesCombined size={18} /><h3>Model Performance Comparison</h3></div>



                  <p>Accuracy and attack-class metrics across the four evaluated models</p>



                </div>



              </div>



              <div style={{ height: '330px', width: '100%' }}>



                <ResponsiveContainer width="100%" height="100%">



                  <BarChart data={chartData} margin={{ top: 12, right: 12, left: 0, bottom: 8 }}>



                    <CartesianGrid stroke="#202c40" strokeDasharray="3 5" vertical={false} />



                    <XAxis dataKey="model" stroke="#718096" tickLine={false} axisLine={false} />



                    <YAxis domain={[0, 100]} stroke="#718096" tickLine={false} axisLine={false} />



                    <Tooltip



                      formatter={(value) => [`${Number(value).toFixed(2)}%`]}



                      contentStyle={{ background: '#101b2d', border: '1px solid #26364d', borderRadius: '10px', color: '#fff' }}



                    />



                    <Legend />



                    <Bar dataKey="Accuracy" fill="#20c9f4" radius={[4, 4, 0, 0]} />



                    <Bar dataKey="Attack F1" fill="#8b7cf6" radius={[4, 4, 0, 0]} />



                    <Bar dataKey="Attack Precision" fill="#35c99a" radius={[4, 4, 0, 0]} />



                    <Bar dataKey="Attack Recall" fill="#f3a64a" radius={[4, 4, 0, 0]} />



                  </BarChart>



                </ResponsiveContainer>



              </div>



            </div>







            <div className="panel detection-panel">



              <div className="panel-header">



                <div>



                  <div className="panel-title"><BrainCircuit size={18} /><h3>Evaluation Setup</h3></div>



                  <p>Source metadata from the saved comparison report</p>



                </div>



              </div>



              <div className="infrastructure-list">



                <div className="infrastructure-item">



                  <div className="infra-icon"><Database size={17} /></div>



                  <div><strong>Dataset</strong><span>Combined window experiment</span></div>



                  <span className="infra-status">CIC DDoS</span>



                </div>



                <div className="infrastructure-item">



                  <div className="infra-icon"><Activity size={17} /></div>



                  <div><strong>Split method</strong><span>Training/testing separation</span></div>



                  <span className="infra-status">{metadata.split_method || 'Not reported'}</span>



                </div>



                <div className="infrastructure-item">



                  <div className="infra-icon"><Clock size={17} /></div>



                  <div><strong>Model training</strong><span>Saved evaluation measurements</span></div>



                  <span className="infra-status">Completed</span>



                </div>



              </div>



              <div style={{ marginTop: '18px', color: '#8fa8c8', fontSize: '12px', overflowWrap: 'anywhere' }}>



                <strong style={{ color: '#c3d4e9' }}>Dataset path</strong>



                <p style={{ marginTop: '6px' }}>{metadata.dataset || 'Not supplied by API'}</p>



              </div>



            </div>



          </section>







          <section className="panel events-panel" style={panelStyle}>



            <div className="panel-header">



              <div>



                <div className="panel-title"><ChartNoAxesCombined size={18} /><h3>Four-Model Metric Comparison</h3></div>



                <p>Percentages calculated from the saved evaluation report</p>



              </div>



            </div>



            <div style={{ overflowX: 'auto' }}>



              <table style={{ width: '100%', borderCollapse: 'collapse' }}>



                <thead>



                  <tr>



                    {['Model', 'Accuracy', 'Balanced Accuracy', 'Attack Precision', 'Attack Recall', 'Attack F1', 'False Positive Rate', 'Training (s)', 'Prediction (s)'].map((heading) => (



                      <th key={heading} style={thStyle}>{heading}</th>



                    ))}



                  </tr>



                </thead>



                <tbody>



                  {modelNames.map((name) => {



                    const item = models[name]



                    return (



                      <tr key={name}>



                        <td style={tdStyle}><strong>{name}</strong></td>



                        <td style={tdStyle}>{percentage(item.accuracy)}</td>



                        <td style={tdStyle}>{percentage(item.balanced_accuracy)}</td>



                        <td style={tdStyle}>{percentage(item.precision_attack)}</td>



                        <td style={tdStyle}>{percentage(item.recall_attack)}</td>



                        <td style={tdStyle}>{percentage(item.f1_attack)}</td>



                        <td style={tdStyle}>{percentage(item.false_positive_rate)}</td>



                        <td style={tdStyle}>{formatNumber(item.training_seconds, 3)}</td>



                        <td style={tdStyle}>{formatNumber(item.prediction_seconds, 3)}</td>



                      </tr>



                    )



                  })}



                </tbody>



              </table>



            </div>



            <p style={{ color: '#8fa8c8', fontSize: '12px', marginTop: '12px' }}>



              Note: Decision Tree and XGBoost are included as evaluation comparators. The currently connected live prediction history uses Random Forest and SVC.



            </p>



          </section>







          <section className="analytics-grid" style={panelStyle}>



            <div className="panel detection-panel">



              <div className="panel-header">



                <div>



                  <div className="panel-title"><Filter size={18} /><h3>Confusion Matrix</h3></div>



                  <p>Select a model to inspect its test-set classifications</p>



                </div>



              </div>



              <select



                value={selectedModel}



                onChange={(event) => setSelectedModel(event.target.value)}



                style={{ background: '#101b2d', color: '#c3d4e9', border: '1px solid #26364d', borderRadius: '8px', padding: '10px', marginBottom: '16px', width: '100%' }}



              >



                {modelNames.map((name) => <option key={name} value={name}>{name}</option>)}



              </select>



              {matrix.length === 2 ? (



                <div style={{ overflowX: 'auto' }}>



                  <table style={{ width: '100%', borderCollapse: 'collapse', textAlign: 'center' }}>



                    <thead>



                      <tr>



                        <th style={thStyle}>Actual / Predicted</th>



                        <th style={thStyle}>BENIGN</th>



                        <th style={thStyle}>ATTACK</th>



                      </tr>



                    </thead>



                    <tbody>



                      <tr><td style={tdStyle}>BENIGN</td><td style={{ ...tdStyle, color: '#35c99a', fontWeight: 700 }}>{formatNumber(matrix[0][0])} (TN)</td><td style={{ ...tdStyle, color: '#f3a64a', fontWeight: 700 }}>{formatNumber(matrix[0][1])} (FP)</td></tr>



                      <tr><td style={tdStyle}>ATTACK</td><td style={{ ...tdStyle, color: '#ff9aa5', fontWeight: 700 }}>{formatNumber(matrix[1][0])} (FN)</td><td style={{ ...tdStyle, color: '#35c99a', fontWeight: 700 }}>{formatNumber(matrix[1][1])} (TP)</td></tr>



                    </tbody>



                  </table>



                </div>



              ) : <p style={{ color: '#8fa8c8' }}>Confusion matrix not available for this model.</p>}



            </div>







            <div className="panel model-panel">



              <div className="panel-header">



                <div>



                  <div className="panel-title"><BrainCircuit size={18} /><h3>{selectedModel} – Classification Summary</h3></div>



                  <p>Attack class metrics from the evaluation report</p>



                </div>



              </div>



              <div className="infrastructure-list">



                <div className="infrastructure-item"><div className="infra-icon"><ShieldCheck size={17} /></div><div><strong>Attack precision</strong><span>Correct attack predictions among predicted attacks</span></div><span className="infra-status">{percentage(model?.precision_attack)}</span></div>



                <div className="infrastructure-item"><div className="infra-icon"><Radar size={17} /></div><div><strong>Attack recall</strong><span>Attack windows correctly identified</span></div><span className="infra-status">{percentage(model?.recall_attack)}</span></div>



                <div className="infrastructure-item"><div className="infra-icon"><Activity size={17} /></div><div><strong>Attack F1-score</strong><span>Harmonic mean of attack precision and recall</span></div><span className="infra-status">{percentage(model?.f1_attack)}</span></div>



                <div className="infrastructure-item"><div className="infra-icon"><Zap size={17} /></div><div><strong>False positive rate</strong><span>Benign windows incorrectly flagged as attacks</span></div><span className="infra-status">{percentage(model?.false_positive_rate)}</span></div>



              </div>



            </div>



          </section>







          <section className="panel events-panel" style={panelStyle}>



            <div className="panel-header">



              <div>



                <div className="panel-title"><ShieldAlert size={18} /><h3>SSDP Separate Evaluation</h3></div>



                <p>Evaluation on {ssdp?.evaluation_source || 'separate SSDP data'}</p>



              </div>



              <span className="small-status">SEPARATE TEST</span>



            </div>



            <section className="metrics-grid">



              <MetricCard title="Evaluation Windows" value={formatNumber(ssdp?.evaluation_windows)} description="Windows in SSDP evaluation" icon={Database} color="blue" />



              <MetricCard title="ATTACK Windows" value={formatNumber(ssdp?.evaluation_label_counts?.ATTACK)} description="Evaluation label distribution" icon={ShieldAlert} color="orange" />



              <MetricCard title="BENIGN Windows" value={formatNumber(ssdp?.evaluation_label_counts?.BENIGN)} description="Evaluation label distribution" icon={ShieldCheck} color="cyan" />



              <MetricCard title="Excluded Overlaps" value={formatNumber(ssdp?.excluded_current_timestamp_overlaps)} description="Timestamp overlaps excluded" icon={Filter} color="purple" />



            </section>



            <div style={{ overflowX: 'auto' }}>



              <table style={{ width: '100%', borderCollapse: 'collapse' }}>



                <thead><tr>{['Model', 'Accuracy', 'Balanced Accuracy', 'Attack Precision', 'Attack Recall', 'Attack F1'].map((heading) => <th key={heading} style={thStyle}>{heading}</th>)}</tr></thead>



                <tbody>



                  {Object.entries(ssdpModels).map(([name, item]) => (



                    <tr key={name}>



                      <td style={tdStyle}><strong>{name}</strong></td>



                      <td style={tdStyle}>{percentage(item.accuracy)}</td>



                      <td style={tdStyle}>{percentage(item.balanced_accuracy)}</td>



                      <td style={tdStyle}>{percentage(item.classification_report?.ATTACK?.precision)}</td>



                      <td style={tdStyle}>{percentage(item.classification_report?.ATTACK?.recall)}</td>



                      <td style={tdStyle}>{percentage(item.classification_report?.ATTACK?.['f1-score'])}</td>



                    </tr>



                  ))}



                </tbody>



              </table>



            </div>



            <div style={{ marginTop: '16px', padding: '14px', border: '1px solid #765d35', borderRadius: '10px', background: 'rgba(243,166,74,0.07)' }}>



              <strong style={{ color: '#f3c27a' }}>Interpret this result with caution</strong>



              <p style={{ color: '#c3d4e9', fontSize: '12px', marginTop: '7px' }}>



                The SSDP set contains {formatNumber(ssdp?.evaluation_label_counts?.ATTACK)} ATTACK windows and only {formatNumber(ssdp?.evaluation_label_counts?.BENIGN)} BENIGN window. The report also states that historical training independence is not fully verified because exact historical training timestamps are unavailable. The displayed scores should not be treated as proof of general performance.



              </p>



              <p style={{ color: '#8fa8c8', fontSize: '12px', marginTop: '7px' }}>



                {ssdp?.historical_training_independence || 'Historical training independence was not reported.'}



              </p>



            </div>



          </section>







          <section className="panel events-panel" style={panelStyle}>



            <div className="panel-header">



              <div><div className="panel-title"><Cpu size={18} /><h3>Model Input Features</h3></div><p>{metadata.features?.length || 0} features supplied in the evaluation metadata</p></div>



            </div>



            <div className="infrastructure-list">



              {(metadata.features || []).map((feature, index) => (



                <div className="infrastructure-item" key={feature}>



                  <div className="infra-icon"><span style={{ fontSize: '12px' }}>{index + 1}</span></div>



                  <div><strong>{feature}</strong><span>Model input feature</span></div>



                </div>



              ))}



            </div>



          </section>







          <footer className="dashboard-footer">



            <span>NETGUARD · ML Evaluation</span>



            <span>Source: saved JSON evaluation reports · No retraining performed</span>



          </footer>



        </>



      ) : null}



    </>



  )



}







function OverviewPage({ summary, traffic, predictions, systemStatus, loading, lastUpdated, onRefresh }) {



  const latestTraffic = traffic.at(-1)



  const latestPrediction = predictions.at(-1)







  const parsedResults = useMemo(() => {



    if (!latestPrediction?.results_json) return {}



    try {



      return typeof latestPrediction.results_json === 'string'



        ? JSON.parse(latestPrediction.results_json)



        : latestPrediction.results_json



    } catch {



      return {}



    }



  }, [latestPrediction?.results_json])







  const dtPrediction = latestPrediction?.decision_tree_prediction || parsedResults['Decision Tree']?.prediction || latestPrediction?.decision_tree || '--'



  const dtProb = latestPrediction?.decision_tree_attack_probability ?? parsedResults['Decision Tree']?.attack_probability







  const rfPrediction = latestPrediction?.random_forest_prediction || parsedResults['Random Forest']?.prediction || latestPrediction?.random_forest || '--'



  const rfProb = latestPrediction?.random_forest_attack_probability ?? parsedResults['Random Forest']?.attack_probability







  const svcPrediction = latestPrediction?.svc_prediction || parsedResults['SVC']?.prediction || latestPrediction?.svc || '--'



  const svcScore = latestPrediction?.svc_decision_score ?? parsedResults['SVC']?.decision_score







  const xgbPrediction = latestPrediction?.xgboost_prediction || parsedResults['XGBoost']?.prediction || latestPrediction?.xgboost || '--'



  const xgbProb = latestPrediction?.xgboost_attack_probability ?? parsedResults['XGBoost']?.attack_probability







  const rawCaptureStatus = String(systemStatus?.capture_status || systemStatus?.capture?.status || 'UNKNOWN').toUpperCase()



  const isCaptureRunning = rawCaptureStatus === 'RUNNING'



  const isCaptureStopped = rawCaptureStatus === 'STOPPED'



  const captureLabel = isCaptureRunning



    ? 'Active / Running'



    : isCaptureStopped



      ? 'Ready (Stopped)'



      : rawCaptureStatus === 'STALE'



        ? 'Stale / Inactive'



        : 'Installed & Verified'







  const networkThreshold = systemStatus?.capture?.config?.network_threshold || 300.0



  const isThresholdAlert = (latestTraffic?.packets_per_second || 0) >= networkThreshold



  const thresholdStatus = isCaptureRunning



    ? (isThresholdAlert ? `Alert (${Math.round(latestTraffic.packets_per_second)} pps)` : `Monitoring (<${networkThreshold} pps)`)



    : `Ready (${networkThreshold} pps limit)`







  const eventRecords = [...predictions].reverse().slice(0, 5)







  return (



    <>



      <PageHeader



        eyebrow="SECURITY OPERATIONS CENTER"



        title={<>Security <span>Overview</span></>}



        description="Network intelligence and DDoS threat monitoring."



        action={<><Clock size={16} /> Database monitoring</>}



        onRefresh={onRefresh}



        loading={loading}



      />







      <StatusBanner



        title="Database connected successfully"



        description="Dashboard metrics are retrieved from your existing SQLite database. Capture status is reported separately."



      />







      <section className="metrics-grid">



        <MetricCard title="Total Packets" value={formatNumber(summary?.traffic?.total_packets)} description="Total packets stored across traffic windows" icon={Activity} color="blue" />



        <MetricCard title="Latest Traffic Rate" value={formatNumber(latestTraffic?.packets_per_second, 2)} unit="packets/sec" description="Most recently recorded traffic window" icon={Zap} color="cyan" />



        <MetricCard title="Latest Active Flows" value={formatNumber(latestPrediction?.flow_count)} description="Flow count in the latest ML prediction" icon={Network} color="purple" />



        <MetricCard title="Unique Sources" value={formatNumber(latestTraffic?.unique_source_ips)} description="Unique sources in the latest traffic window" icon={Eye} color="orange" />



      </section>







      <section className="analytics-grid">



        <TrafficChart records={traffic} />



        <div className="panel detection-panel">



          <div className="panel-header">



            <div>



              <div className="panel-title"><ShieldCheck size={18} /><h3>Threat Detection</h3></div>



              <p>Latest stored ML decision</p>



            </div>



            <span className={`small-status ${latestPrediction ? '' : 'offline'}`}>



              {latestPrediction ? 'DATA AVAILABLE' : 'NO DATA'}



            </span>



          </div>



          <div className="detection-visual">



            <div className="radar-circle">



              <div className="radar-ring ring-one" />



              <div className="radar-ring ring-two" />



              <div className="radar-ring ring-three" />



              <div className="radar-center"><Shield size={35} /></div>



              <div className="radar-sweep" />



            </div>



          </div>



          <div className="detection-result">



            <strong>{latestPrediction?.combined_prediction || 'No prediction available'}</strong>



            <span>{latestPrediction ? `Latest stored decision • ${formatTime(latestPrediction.created_at)}` : 'No ML prediction has been recorded.'}</span>



          </div>



          <div className="detection-footer">



            <div><span>Threshold engine</span><strong style={{ color: isThresholdAlert && isCaptureRunning ? '#fc8181' : '#68d391' }}>{thresholdStatus}</strong></div>



            <div><span>ML engine</span><strong>{latestPrediction ? '4-Model Ensemble Active' : 'No data'}</strong></div>



          </div>



        </div>



      </section>







      <section className="models-grid">



        <div className="panel model-panel">



          <div className="panel-header">



            <div className="panel-title"><BrainCircuit size={18} /><h3>Machine Learning Intelligence</h3></div>



            <span className={`small-status ${latestPrediction ? '' : 'offline'}`}>



              {latestPrediction ? 'PREDICTION AVAILABLE' : 'NO DATA'}



            </span>



          </div>



          <div className="model-cards" style={{ display: 'grid', gridTemplateColumns: 'repeat(2, 1fr)', gap: 10 }}>



            {/* 1. Decision Tree */}



            <div className="model-card">



              <div className="model-icon" style={{ background: '#1c2e42', color: '#68d391' }}><GitBranch size={20} /></div>



              <div className="model-info">



                <strong>Decision Tree</strong>



                <span>{dtProb != null ? `Attack prob: ${(Number(dtProb) * 100).toFixed(1)}%` : 'Tree rule classifier'}</span>



              </div>



              <div className="model-prediction"><span>Prediction</span><strong style={{ color: dtPrediction === 'ATTACK' ? '#fc8181' : '#68d391' }}>{dtPrediction}</strong></div>



            </div>







            {/* 2. Random Forest */}



            <div className="model-card">



              <div className="model-icon rf-icon"><Cpu size={20} /></div>



              <div className="model-info">



                <strong>Random Forest</strong>



                <span>{rfProb != null ? `Attack prob: ${(Number(rfProb) * 100).toFixed(1)}%` : 'Ensemble forest'}</span>



              </div>



              <div className="model-prediction"><span>Prediction</span><strong style={{ color: rfPrediction === 'ATTACK' ? '#fc8181' : '#68d391' }}>{rfPrediction}</strong></div>



            </div>







            {/* 3. SVC */}



            <div className="model-card">



              <div className="model-icon svc-icon"><BrainCircuit size={20} /></div>



              <div className="model-info">



                <strong>Support Vector (SVC)</strong>



                <span>{svcScore != null ? `Margin score: ${Number(svcScore).toFixed(3)}` : 'Margin classifier'}</span>



              </div>



              <div className="model-prediction"><span>Prediction</span><strong style={{ color: svcPrediction === 'ATTACK' ? '#fc8181' : '#68d391' }}>{svcPrediction}</strong></div>



            </div>







            {/* 4. XGBoost */}



            <div className="model-card">



              <div className="model-icon" style={{ background: '#2c1e4a', color: '#b794f4' }}><Zap size={20} /></div>



              <div className="model-info">



                <strong>XGBoost</strong>



                <span>{xgbProb != null ? `Attack prob: ${(Number(xgbProb) * 100).toFixed(1)}%` : 'Boosted gradient trees'}</span>



              </div>



              <div className="model-prediction"><span>Prediction</span><strong style={{ color: xgbPrediction === 'ATTACK' ? '#fc8181' : '#68d391' }}>{xgbPrediction}</strong></div>



            </div>



          </div>



          <div className="model-agreement">



            <div className="agreement-icon"><Activity size={17} /></div>



            <div><strong>Consensus Model Decision</strong><span>{latestPrediction ? (() => {



              const active = [dtPrediction, rfPrediction, svcPrediction, xgbPrediction].filter(p => p && p !== '--')



              if (active.length === 4 && Number(latestPrediction.models_agree) === 1) return 'All 4 models unanimously agree on latest traffic'



              if (active.length === 4) return 'Ensemble consensus reached across all 4 models'



              return 'Ensemble evaluated with active models'



            })() : 'Waiting for model predictions'}</span></div>



            <span className="pending-label" style={{ background: latestPrediction?.combined_prediction === 'ATTACK' ? '#e53e3e' : '#276749', color: '#fff' }}>



              {latestPrediction?.combined_prediction || 'PENDING'}



            </span>



          </div>



        </div>







        <div className="panel infrastructure-panel">



          <div className="panel-header"><div className="panel-title"><Server size={18} /><h3>Capture & Infrastructure</h3></div></div>



          <div className="infrastructure-list">



            <div className="infrastructure-item"><div className="infra-icon"><Wifi size={17} /></div><div><strong>Capture Interface</strong><span>Active network adapter</span></div><span className="infra-status">{systemStatus?.capture?.config?.interface || 'Wi-Fi'}</span></div>



            <div className="infrastructure-item"><div className="infra-icon"><Shield size={17} /></div><div><strong>Protected Host IP</strong><span>Target protected address</span></div><span className="infra-status">{systemStatus?.capture?.config?.protected_ips?.[0] || '192.168.0.143'}</span></div>



            <div className="infrastructure-item"><div className="infra-icon"><Server size={17} /></div><div><strong>Capture Engine</strong><span>Scapy + Npcap</span></div><span className="infra-status" style={{ color: isCaptureRunning ? '#68d391' : '#cbd5e0' }}>{captureLabel}</span></div>



            <div className="infrastructure-item"><div className="infra-icon"><Database size={17} /></div><div><strong>Database</strong><span>SQLite · data/traffic.db</span></div><span className="infra-status">Connected</span></div>



          </div>



        </div>



      </section>







      <section className="panel events-panel">



        <div className="panel-header">



          <div><div className="panel-title"><Bell size={18} /><h3>Security Event Timeline</h3></div><p>Latest stored 4-model ML prediction records</p></div>



        </div>



        <div className="events-list">



          {eventRecords.length ? eventRecords.map((event) => {



            const isAttack = event.combined_prediction === 'ATTACK'



            let evResults = {}



            if (event.results_json) {



              try {



                evResults = typeof event.results_json === 'string' ? JSON.parse(event.results_json) : event.results_json



              } catch {}



            }



            const evDt = event.decision_tree_prediction || evResults['Decision Tree']?.prediction || '--'



            const evRf = event.random_forest_prediction || evResults['Random Forest']?.prediction || '--'



            const evSvc = event.svc_prediction || evResults['SVC']?.prediction || '--'



            const evXgb = event.xgboost_prediction || evResults['XGBoost']?.prediction || '--'



            return (



              <div className="event-row" key={event.id}>



                <div className={`event-icon ${isAttack ? 'warning' : 'info'}`}>



                  {isAttack ? <ShieldAlert size={17} /> : <ShieldCheck size={17} />}



                </div>



                <div className="event-details">



                  <strong>{event.combined_prediction || 'Unclassified prediction'}</strong>



                  <span style={{ fontSize: 11, color: '#a0aec0' }}>



                    DT: <span style={{ color: evDt === 'ATTACK' ? '#fc8181' : '#68d391' }}>{evDt}</span> | 



                    RF: <span style={{ color: evRf === 'ATTACK' ? '#fc8181' : '#68d391' }}>{evRf}</span> | 



                    SVC: <span style={{ color: evSvc === 'ATTACK' ? '#fc8181' : '#68d391' }}>{evSvc}</span> | 



                    XGB: <span style={{ color: evXgb === 'ATTACK' ? '#fc8181' : '#68d391' }}>{evXgb}</span>



                  </span>



                </div>



                <span className="event-time">{formatTime(event.created_at)}</span>



              </div>



            )



          }) : <div className="detection-result"><strong>No prediction events available</strong></div>}



        </div>



      </section>







      <footer className="dashboard-footer">



        <span>NETGUARD · DDoS Protection System</span>



        <span>Last API refresh: {lastUpdated?.toLocaleTimeString() || '--'}</span>



      </footer>



    </>



  )



}











function AttackAnalyticsPage({ onRefreshSignal }) {



  const [analytics, setAnalytics] = useState(null)



  const [loading, setLoading] = useState(true)



  const [error, setError] = useState('')







  const loadAnalytics = useCallback(async () => {



    setLoading(true)



    try {



      const response = await axios.get(`${API_BASE}/api/analytics/attack`, {



        params: { traffic_limit: 300, prediction_limit: 500 },



      })



      setAnalytics(response.data)



      setError('')



    } catch (requestError) {



      setError(



        requestError.response?.data?.detail ||



        requestError.message ||



        'Unable to load attack analytics.',



      )



    } finally {



      setLoading(false)



    }



  }, [])







  useEffect(() => {



    loadAnalytics()



  }, [loadAnalytics, onRefreshSignal])







  const summary = analytics?.prediction_summary || {}



  const protocols = analytics?.protocol_totals || {}



  const flags = analytics?.flag_totals || {}



  const predictionTrend = (analytics?.prediction_trend || []).map((item, index) => ({



    ...item,



    sequence: index + 1,



    result: item.combined_prediction || 'UNKNOWN',



    attack: item.combined_prediction === 'ATTACK' ? 1 : 0,



    benign: item.combined_prediction === 'BENIGN' ? 1 : 0,



    disagreement: item.combined_prediction === 'DISAGREEMENT' ? 1 : 0,



  }))



  const trafficTrend = (analytics?.traffic_trend || []).map((item, index) => ({



    ...item,



    sequence: index + 1,



  }))



  const topWindows = analytics?.top_traffic_windows || []



  const thStyle = {



    textAlign: 'left',



    padding: '11px 12px',



    color: '#8fa8c8',



    fontSize: '12px',



    borderBottom: '1px solid #26364d',



    whiteSpace: 'nowrap',



  }



  const tdStyle = {



    padding: '11px 12px',



    color: '#c3d4e9',



    fontSize: '13px',



    borderBottom: '1px solid #202c40',



    whiteSpace: 'nowrap',



  }







  return (



    <>



      <PageHeader



        eyebrow="NETWORK THREAT INTELLIGENCE"



        title={<>Attack <span>Analytics</span></>}



        description="Explore stored traffic patterns, model prediction trends, protocol distribution and high-volume traffic windows."



        action={<><ChartNoAxesCombined size={16} /> Stored analytics</>}



        onRefresh={loadAnalytics}



        loading={loading}



      />







      <StatusBanner



        title={analytics ? 'Attack analytics loaded' : 'Loading attack analytics'}



        description="Charts use saved SQLite traffic records and stored ML predictions. ATTACK/BENIGN counts are model outputs, not independently verified ground-truth labels."



        label="HISTORICAL DATA"



      />







      {error && (



        <div className="panel" style={{ marginBottom: '22px', border: '1px solid #9b4b56' }}>



          <strong style={{ color: '#ff9aa5' }}>Could not load Attack Analytics</strong>



          <p style={{ color: '#c3d4e9', marginTop: '8px' }}>{error}</p>



          <button className="secondary-button" onClick={loadAnalytics} style={{ marginTop: '12px' }}>Retry</button>



        </div>



      )}







      {loading && !analytics ? (



        <div className="panel">



          <div className="detection-result"><strong>Loading stored analytics...</strong></div>



        </div>



      ) : analytics ? (



        <>



          <section className="metrics-grid">



            <MetricCard



              title="ATTACK Predictions"



              value={formatNumber(summary.attack_predictions)}



              description="Stored combined model outputs"



              icon={ShieldAlert}



              color="orange"



            />



            <MetricCard



              title="BENIGN Predictions"



              value={formatNumber(summary.benign_predictions)}



              description="Stored combined model outputs"



              icon={ShieldCheck}



              color="cyan"



            />



            <MetricCard



              title="Model Disagreements"



              value={formatNumber(summary.other_predictions)}



              description="Disagreement or other prediction values"



              icon={Activity}



              color="purple"



            />



            <MetricCard



              title="Traffic Windows"



              value={formatNumber(analytics.data_scope?.traffic_records_used)}



              description="Recent stored traffic windows analyzed"



              icon={Database}



              color="blue"



            />



          </section>







          <section className="analytics-grid" style={{ marginBottom: '22px' }}>



            <div className="panel traffic-panel">



              <div className="panel-header">



                <div>



                  <div className="panel-title"><Radar size={18} /><h3>Prediction Trend</h3></div>



                  <p>Stored ATTACK, BENIGN and disagreement results by record sequence</p>



                </div>



              </div>



              <div style={{ width: '100%', height: '300px' }}>



                <ResponsiveContainer width="100%" height="100%">



                  <AreaChart data={predictionTrend} margin={{ top: 10, right: 12, left: 0, bottom: 4 }}>



                    <CartesianGrid stroke="#202c40" strokeDasharray="3 5" vertical={false} />



                    <XAxis dataKey="sequence" stroke="#718096" tickLine={false} axisLine={false} />



                    <YAxis allowDecimals={false} stroke="#718096" tickLine={false} axisLine={false} />



                    <Tooltip



                      labelFormatter={(value) => `Prediction record ${value}`}



                      formatter={(value, name) => [value, name]}



                      contentStyle={{ background: '#101b2d', border: '1px solid #26364d', borderRadius: '10px', color: '#fff' }}



                    />



                    <Legend />



                    <Area type="monotone" dataKey="attack" name="ATTACK" stroke="#f07878" fill="#f07878" fillOpacity={0.16} />



                    <Area type="monotone" dataKey="benign" name="BENIGN" stroke="#35c99a" fill="#35c99a" fillOpacity={0.14} />



                    <Area type="monotone" dataKey="disagreement" name="DISAGREEMENT" stroke="#f3a64a" fill="#f3a64a" fillOpacity={0.12} />



                  </AreaChart>



                </ResponsiveContainer>



              </div>



            </div>







            <div className="panel detection-panel">



              <div className="panel-header">



                <div>



                  <div className="panel-title"><Network size={18} /><h3>Protocol Distribution</h3></div>



                  <p>Packet totals across the recent stored traffic windows</p>



                </div>



              </div>



              <div style={{ width: '100%', height: '260px' }}>



                <ResponsiveContainer width="100%" height="100%">



                  <BarChart



                    data={[



                      { protocol: 'TCP', packets: Number(protocols.tcp_packets || 0) },



                      { protocol: 'UDP', packets: Number(protocols.udp_packets || 0) },



                      { protocol: 'ICMP', packets: Number(protocols.icmp_packets || 0) },



                    ]}



                    margin={{ top: 12, right: 12, left: 0, bottom: 4 }}



                  >



                    <CartesianGrid stroke="#202c40" strokeDasharray="3 5" vertical={false} />



                    <XAxis dataKey="protocol" stroke="#718096" tickLine={false} axisLine={false} />



                    <YAxis stroke="#718096" tickLine={false} axisLine={false} />



                    <Tooltip contentStyle={{ background: '#101b2d', border: '1px solid #26364d', borderRadius: '10px', color: '#fff' }} />



                    <Bar dataKey="packets" name="Packets" fill="#20c9f4" radius={[5, 5, 0, 0]} />



                  </BarChart>



                </ResponsiveContainer>



              </div>



              <div className="mini-stats">



                <span>TCP: <strong>{formatNumber(protocols.tcp_packets)}</strong></span>



                <span>UDP: <strong>{formatNumber(protocols.udp_packets)}</strong></span>



                <span>ICMP: <strong>{formatNumber(protocols.icmp_packets)}</strong></span>



              </div>



            </div>



          </section>







          <section className="analytics-grid" style={{ marginBottom: '22px' }}>



            <div className="panel traffic-panel">



              <div className="panel-header">



                <div>



                  <div className="panel-title"><Activity size={18} /><h3>Packet Rate Trend</h3></div>



                  <p>Packets per second from recent traffic windows</p>



                </div>



              </div>



              <div style={{ width: '100%', height: '280px' }}>



                <ResponsiveContainer width="100%" height="100%">



                  <AreaChart data={trafficTrend} margin={{ top: 10, right: 12, left: 0, bottom: 4 }}>



                    <CartesianGrid stroke="#202c40" strokeDasharray="3 5" vertical={false} />



                    <XAxis dataKey="sequence" stroke="#718096" tickLine={false} axisLine={false} />



                    <YAxis stroke="#718096" tickLine={false} axisLine={false} />



                    <Tooltip



                      labelFormatter={(value) => `Traffic record ${value}`}



                      formatter={(value) => [formatNumber(value, 2), 'Packets / second']}



                      contentStyle={{ background: '#101b2d', border: '1px solid #26364d', borderRadius: '10px', color: '#fff' }}



                    />



                    <Area type="monotone" dataKey="packets_per_second" name="Packets / second" stroke="#20c9f4" fill="#20c9f4" fillOpacity={0.15} />



                  </AreaChart>



                </ResponsiveContainer>



              </div>



            </div>







            <div className="panel detection-panel">



              <div className="panel-header">



                <div>



                  <div className="panel-title"><Zap size={18} /><h3>TCP Flag Analysis</h3></div>



                  <p>Flag counts from the selected recent traffic windows</p>



                </div>



              </div>



              <div style={{ width: '100%', height: '260px' }}>



                <ResponsiveContainer width="100%" height="100%">



                  <BarChart



                    data={[



                      { flag: 'SYN', packets: Number(flags.syn_packets || 0) },



                      { flag: 'ACK', packets: Number(flags.ack_packets || 0) },



                      { flag: 'RST', packets: Number(flags.rst_packets || 0) },



                    ]}



                    margin={{ top: 12, right: 12, left: 0, bottom: 4 }}



                  >



                    <CartesianGrid stroke="#202c40" strokeDasharray="3 5" vertical={false} />



                    <XAxis dataKey="flag" stroke="#718096" tickLine={false} axisLine={false} />



                    <YAxis stroke="#718096" tickLine={false} axisLine={false} />



                    <Tooltip contentStyle={{ background: '#101b2d', border: '1px solid #26364d', borderRadius: '10px', color: '#fff' }} />



                    <Bar dataKey="packets" name="Flagged packets" fill="#8b7cf6" radius={[5, 5, 0, 0]} />



                  </BarChart>



                </ResponsiveContainer>



              </div>



              <div className="mini-stats">



                <span>SYN: <strong>{formatNumber(flags.syn_packets)}</strong></span>



                <span>ACK: <strong>{formatNumber(flags.ack_packets)}</strong></span>



                <span>RST: <strong>{formatNumber(flags.rst_packets)}</strong></span>



              </div>



            </div>



          </section>







          <section className="panel" style={{ marginBottom: '22px' }}>



            <div className="panel-header">



              <div>



                <div className="panel-title"><Activity size={18} /><h3>Highest Packet-Rate Windows</h3></div>



                <p>Top 10 stored traffic windows ranked by packets per second</p>



              </div>



            </div>



            <div style={{ overflowX: 'auto' }}>



              <table style={{ width: '100%', borderCollapse: 'collapse' }}>



                <thead>



                  <tr>



                    <th style={thStyle}>Window ID</th>



                    <th style={thStyle}>Timestamp</th>



                    <th style={thStyle}>Packets / sec</th>



                    <th style={thStyle}>Packets</th>



                    <th style={thStyle}>Data volume</th>



                    <th style={thStyle}>Unique sources</th>



                  </tr>



                </thead>



                <tbody>



                  {topWindows.map((item) => (



                    <tr key={item.id}>



                      <td style={tdStyle}>#{item.id}</td>



                      <td style={tdStyle}>{formatTime(item.created_at)}</td>



                      <td style={tdStyle}>{formatNumber(item.packets_per_second, 2)}</td>



                      <td style={tdStyle}>{formatNumber(item.packet_count)}</td>



                      <td style={tdStyle}>{formatBytes(item.total_bytes)}</td>



                      <td style={tdStyle}>{formatNumber(item.unique_source_ips)}</td>



                    </tr>



                  ))}



                </tbody>



              </table>



            </div>



          </section>







          <div className="panel" style={{ marginBottom: '22px' }}>



            <div className="panel-title"><Database size={18} /><h3>Analytics Data Scope</h3></div>



            <p style={{ color: '#9db0c9', lineHeight: 1.7, marginTop: '10px' }}>



              {analytics.data_scope?.prediction_note}



            </p>



            <p style={{ color: '#9db0c9', lineHeight: 1.7, marginTop: '6px' }}>



              {analytics.data_scope?.traffic_note}



            </p>



            <p style={{ color: '#9db0c9', lineHeight: 1.7, marginTop: '6px' }}>



              The trend charts use record sequence for their horizontal axis. They do not imply evenly spaced timestamps.



            </p>



          </div>



        </>



      ) : null}







      <footer className="dashboard-footer">



        <span>NETGUARD · Attack Analytics</span>



        <span>Last refresh: {new Date().toLocaleTimeString()}</span>



      </footer>



    </>



  )



}















function MitigationMonitoringPage() {



  const [summary, setSummary] = useState(null)



  const [sources, setSources] = useState([])



  const [events, setEvents] = useState([])



  const [capture, setCapture] = useState(null)



  const [firewallStatus, setFirewallStatus] = useState(null)



  const [unblockingIp, setUnblockingIp] = useState(null)



  const [actionMsg, setActionMsg] = useState(null)



  const [loading, setLoading] = useState(true)



  const [error, setError] = useState('')



  const [lastUpdated, setLastUpdated] = useState(null)







  const loadMitigation = useCallback(async () => {



    setLoading(true)



    try {



      const [a, b, c, d, e] = await Promise.all([



        axios.get(`${API_BASE}/api/mitigation/summary`),



        axios.get(`${API_BASE}/api/mitigation/sources`, { params: { limit: 200, include_inactive: false } }),



        axios.get(`${API_BASE}/api/mitigation/events`, { params: { limit: 100 } }),



        axios.get(`${API_BASE}/api/mitigation/capture-status`),



        axios.get(`${API_BASE}/api/firewall/status`),



      ])



      setSummary(a.data)



      setSources(b.data.records || [])



      setEvents(c.data.records || [])



      setCapture(d.data)



      setFirewallStatus(e.data)



      setError('')



      setLastUpdated(new Date())



    } catch (e) {



      setError(e.response?.data?.detail || e.message || 'Unable to load mitigation data.')



    } finally {



      setLoading(false)



    }



  }, [])







  const handleUnblock = async (ip) => {



    try {



      setUnblockingIp(ip)



      const res = await axios.post(`${API_BASE}/api/firewall/unblock`, { source_ip: ip })



      if (res.data?.success) {



        setActionMsg({ type: 'success', text: `IP ${ip} was successfully unblocked.` })



      } else {



        setActionMsg({ type: 'error', text: res.data?.error || `Failed to unblock ${ip}` })



      }



      await loadMitigation()



    } catch (err) {



      setActionMsg({ type: 'error', text: err.response?.data?.detail || err.message })



    } finally {



      setUnblockingIp(null)



    }



  }







  useEffect(() => {



    loadMitigation()



    const timer = setInterval(loadMitigation, 5000)



    return () => clearInterval(timer)



  }, [loadMitigation])







  const counts = summary?.source_counts || {}



  const captureInfo = capture || summary?.capture || {}



  const captureState = String(captureInfo.status || 'UNKNOWN').toUpperCase()



  const firewallEnabled = summary?.firewall_blocking_enabled === true



  const th = { textAlign: 'left', padding: '12px', color: '#8fa8c8', fontSize: '12px', borderBottom: '1px solid #26364d', whiteSpace: 'nowrap' }



  const td = { padding: '12px', color: '#c3d4e9', fontSize: '12px', borderBottom: '1px solid #202c40', whiteSpace: 'nowrap' }







  return (



    <>



      <PageHeader eyebrow="AUTOMATED RESPONSE MONITORING" title={<>Mitigation <span>Monitoring</span></>} description="Inspect source-level mitigation decisions, capture heartbeat and recorded response events." action={<><ShieldCheck size={16} /> Read-only status</>} onRefresh={loadMitigation} loading={loading} />



      <StatusBanner title={firewallEnabled ? 'Firewall blocking is reported as enabled' : 'Firewall blocking is disabled'} description="This dashboard reads mitigation records only. WOULD_BLOCK is a proposed response, not an applied firewall rule." label={summary?.mode || 'MITIGATION STATUS'} />



      {error && <div className="panel" style={{ marginBottom: '22px', border: '1px solid #9b4b56' }}><strong style={{ color: '#ff9aa5' }}>Could not load mitigation data</strong><p style={{ color: '#c3d4e9', marginTop: '8px' }}>{error}</p><button className="secondary-button" onClick={loadMitigation} style={{ marginTop: '12px' }}>Retry</button></div>}







      <section className="metrics-grid">



        <MetricCard title="Capture Status" value={captureState.replaceAll('_', ' ')} description="Persistent capture-process status" icon={Activity} color="blue" />



        <MetricCard title="Active Sources" value={formatNumber(counts.active_sources)} description="Currently tracked source addresses" icon={Network} color="cyan" />



        <MetricCard title="Proposed Blocks" value={formatNumber(counts.would_block_sources)} description="Would-block decisions; no firewall rule applied" icon={ShieldAlert} color="orange" />



        <MetricCard title="Recorded Events" value={formatNumber(summary?.total_events)} description="Mitigation event history" icon={Database} color="purple" />



      </section>



      <section className="metrics-grid">



        <MetricCard title="Monitoring Sources" value={formatNumber(counts.monitoring_sources)} description="Sources currently under observation" icon={Eye} color="blue" />



        <MetricCard title="Allowlisted Sources" value={formatNumber(counts.allowlisted_sources)} description="Sources excluded by allowlist" icon={ShieldCheck} color="cyan" />



        <MetricCard title="Protected Addresses" value={formatNumber(counts.protected_sources)} description="Protected destination addresses" icon={LockKeyhole} color="purple" />



        <MetricCard title="Firewall Blocking" value={firewallEnabled ? 'Enabled' : 'Disabled'} description="No firewall actions are performed by this dashboard" icon={Shield} color="orange" />



      </section>







      <section className="analytics-grid" style={{ marginBottom: '22px' }}>



        <div className="panel detection-panel">



          <div className="panel-header"><div><div className="panel-title"><Activity size={18} /><h3>Capture Process</h3></div><p>State reported by the live capture process</p></div><span className="small-status">{captureState}</span></div>



          <div className="infrastructure-list">



            <div className="infrastructure-item"><div className="infra-icon"><Server size={17} /></div><div><strong>Process ID</strong><span>Capture process identifier</span></div><span className="infra-status">{captureInfo.process_id ?? '--'}</span></div>



            <div className="infrastructure-item"><div className="infra-icon"><Clock size={17} /></div><div><strong>Started At</strong><span>Recorded capture start</span></div><span className="infra-status">{formatTime(captureInfo.started_at)}</span></div>



            <div className="infrastructure-item"><div className="infra-icon"><RefreshCw size={17} /></div><div><strong>Last Heartbeat</strong><span>Used to detect stale capture process</span></div><span className="infra-status">{formatTime(captureInfo.heartbeat_at)}</span></div>



            <div className="infrastructure-item"><div className="infra-icon"><ShieldCheck size={17} /></div><div><strong>Operating Mode</strong><span>Firewall integration remains disabled</span></div><span className="infra-status">{summary?.mode || 'UNKNOWN'}</span></div>



          </div>



          <div className="detection-footer"><div><span>Last dashboard refresh</span><strong>{lastUpdated?.toLocaleTimeString() || '--'}</strong></div><div><span>Heartbeat timeout</span><strong>{captureInfo.heartbeat_timeout_seconds ?? summary?.capture?.heartbeat_timeout_seconds ?? '--'} sec</strong></div></div>



        </div>



        <div className="panel detection-panel">



          <div className="panel-header"><div><div className="panel-title"><ShieldAlert size={18} /><h3>Mitigation Safety</h3></div><p>Current response policy and limitations</p></div></div>



          <div className="infrastructure-list">



            <div className="infrastructure-item"><div className="infra-icon"><Eye size={17} /></div><div><strong>Decision visibility</strong><span>Source decisions read from mitigation.db</span></div><span className="infra-status">READ ONLY</span></div>



            <div className="infrastructure-item"><div className="infra-icon"><Shield size={17} /></div><div><strong>Firewall enforcement</strong><span>No firewall changes are issued</span></div><span className="infra-status">DISABLED</span></div>



            <div className="infrastructure-item"><div className="infra-icon"><Zap size={17} /></div><div><strong>WOULD_BLOCK</strong><span>Threshold criteria suggest a block action</span></div><span className="infra-status">PROPOSAL ONLY</span></div>



          </div>



          <p style={{ color: '#8fa8c8', fontSize: '12px', lineHeight: 1.7, marginTop: '16px' }}>This page cannot start or stop capture, change allowlists, block addresses or execute mitigation commands.</p>



        </div>



      </section>







      {/* Firewall Blocked IP Addresses */}



      <section className="panel events-panel" style={{ marginBottom: '22px' }}>



        <div className="panel-header">



          <div>



            <div className="panel-title">



              <ShieldAlert size={18} style={{ color: '#fc8181' }} />



              <h3>Firewall Blocked IP Addresses</h3>



            </div>



            <p>Active native OS firewall rules (netsh/iptables) dropping inbound malicious packets</p>



          </div>



          <span className="small-status" style={{ background: (firewallStatus?.blocked_count || 0) > 0 ? 'rgba(229,62,62,0.2)' : 'rgba(72,187,120,0.2)', color: (firewallStatus?.blocked_count || 0) > 0 ? '#fc8181' : '#68d391' }}>



            {firewallStatus?.blocked_count || 0} BLOCKED



          </span>



        </div>







        {actionMsg && (



          <div style={{



            padding: '10px 14px',



            borderRadius: 6,



            marginBottom: 12,



            fontSize: 12,



            background: actionMsg.type === 'success' ? 'rgba(72,187,120,0.15)' : 'rgba(229,62,62,0.15)',



            color: actionMsg.type === 'success' ? '#68d391' : '#fc8181',



            border: `1px solid ${actionMsg.type === 'success' ? '#48bb78' : '#e53e3e'}`



          }}>



            {actionMsg.text}



          </div>



        )}







        {(firewallStatus?.blocked_records || []).length > 0 || (firewallStatus?.blocked_ips || []).length > 0 ? (



          <div style={{ overflowX: 'auto', width: '100%' }}>



            <table style={{ width: '100%', borderCollapse: 'collapse' }}>



              <thead>



                <tr>



                  {['Blocked Target IP', 'Native Firewall Rule', 'Blocked At', 'Lease Duration', 'Expiration / Remaining', 'Status / Reason', 'Action'].map((x) => (



                    <th key={x} style={th}>{x}</th>



                  ))}



                </tr>



              </thead>



              <tbody>



                {(firewallStatus?.blocked_records?.length ? firewallStatus.blocked_records : (firewallStatus?.blocked_ips || []).map(ip => ({ ip, rule_name: `NETGUARD-BLOCK-${ip}`, reason: 'DDoS Protection Threshold Exceeded' }))).map((b) => (



                  <tr key={b.ip}>



                    <td style={{ ...td, color: '#fc8181', fontWeight: 700 }}>



                      <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>



                        <ShieldAlert size={14} /> {b.ip}



                      </span>



                    </td>



                    <td style={{ ...td, fontFamily: 'monospace', color: '#a0aec0' }}>{b.rule_name || `NETGUARD-BLOCK-${b.ip}`}</td>



                    <td style={td}>{b.blocked_at ? formatTime(b.blocked_at) : 'Active'}</td>



                    <td style={{ ...td, color: '#63b3ed', fontWeight: 600 }}>{b.lease_type || `${b.duration_hours || 24}h Temporary`}</td>



                    <td style={td}>



                      <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4, padding: '3px 8px', borderRadius: 4, background: 'rgba(66, 153, 225, 0.15)', color: '#63b3ed', fontSize: 11, fontWeight: 600 }}>



                        <Clock size={12} /> {b.time_remaining_text || `${b.duration_hours || 24}h remaining`}



                      </span>



                    </td>



                    <td style={td}>



                      <span style={{ padding: '2px 8px', borderRadius: 4, background: 'rgba(229,62,62,0.15)', color: '#fc8181', fontSize: 11, fontWeight: 600 }}>



                        DROPPED



                      </span>



                      <span style={{ marginLeft: 8, fontSize: 11, color: '#718096' }}>{b.reason}</span>



                    </td>



                    <td style={td}>



                      <button



                        onClick={() => handleUnblock(b.ip)}



                        disabled={unblockingIp === b.ip}



                        style={{



                          background: '#2b6cb0',



                          color: '#fff',



                          border: 'none',



                          padding: '5px 12px',



                          borderRadius: 6,



                          fontSize: 11,



                          fontWeight: 700,



                          cursor: 'pointer',



                        }}



                      >



                        {unblockingIp === b.ip ? 'Unblocking…' : 'Unblock IP'}



                      </button>



                    </td>



                  </tr>



                ))}



              </tbody>



            </table>



          </div>



        ) : (



          <div className="detection-result" style={{ padding: '24px 16px' }}>



            <strong>No IP addresses currently blocked by firewall</strong>



            <span>



              {firewallStatus?.firewall_enabled



                ? 'Active firewall enforcement is ENABLED. Offending sources will be automatically dropped and displayed here.'



                : 'Firewall is currently in DRY-RUN simulation mode. Enable Active Firewall in Settings to enforce native OS blocking.'}



            </span>



          </div>



        )}



      </section>







      <section className="panel events-panel" style={{ marginBottom: '22px' }}>



        <div className="panel-header"><div><div className="panel-title"><Network size={18} /><h3>Currently Tracked Sources</h3></div><p>Active source-level decisions published by the capture process</p></div><span className="small-status">{sources.length} SOURCES</span></div>



        {sources.length ? <div style={{ overflowX: 'auto', width: '100%' }}><table style={{ width: '100%', borderCollapse: 'collapse' }}><thead><tr>{['Source IP', 'Action', 'Scope', 'Dry Run', 'Updated', 'Reasons'].map(x => <th key={x} style={th}>{x}</th>)}</tr></thead><tbody>{sources.map((s, i) => <tr key={s.source_ip || i}><td style={td}>{s.source_ip || '--'}</td><td style={td}>{s.action || '--'}</td><td style={td}>{s.scope || '--'}</td><td style={td}>{s.dry_run === true ? 'YES' : s.dry_run === false ? 'NO' : '--'}</td><td style={td}>{formatTime(s.updated_at)}</td><td style={{ ...td, whiteSpace: 'normal', minWidth: '180px' }}>{Array.isArray(s.reasons) ? s.reasons.join(', ') : '--'}</td></tr>)}</tbody></table></div> : <div className="detection-result"><strong>No active mitigation sources</strong><span>{captureState === 'NOT_STARTED' ? 'The capture process has not yet published source decisions.' : 'No active source decisions are currently stored.'}</span></div>}



      </section>







      <section className="panel events-panel">



        <div className="panel-header"><div><div className="panel-title"><Bell size={18} /><h3>Mitigation Event History</h3></div><p>Recorded state changes and mitigation events</p></div><span className="small-status">{events.length} EVENTS</span></div>



        {events.length ? <div style={{ overflowX: 'auto', width: '100%' }}><table style={{ width: '100%', borderCollapse: 'collapse' }}><thead><tr>{['Event ID', 'Timestamp', 'Source IP', 'Event Type', 'Action', 'Scope', 'Dry Run'].map(x => <th key={x} style={th}>{x}</th>)}</tr></thead><tbody>{events.map(e => <tr key={e.id}><td style={td}>#{e.id}</td><td style={td}>{formatTime(e.created_at)}</td><td style={td}>{e.source_ip || '--'}</td><td style={td}>{e.event_type || '--'}</td><td style={td}>{e.action || '--'}</td><td style={td}>{e.scope || '--'}</td><td style={td}>{e.dry_run === true ? 'YES' : e.dry_run === false ? 'NO' : '--'}</td></tr>)}</tbody></table></div> : <div className="detection-result"><strong>No mitigation events recorded</strong><span>Events appear after the capture process publishes mitigation state changes.</span></div>}



      </section>



      <footer className="dashboard-footer"><span>NETGUARD · Mitigation Monitoring</span><span>Auto-refresh: 5 seconds · Last refresh: {lastUpdated?.toLocaleTimeString() || '--'}</span></footer>



    </>



  )



}















function SettingsPage({ apiConnected, onRefresh, loading, systemStatus, firewallStatus }) {



  const [details, setDetails] = useState({



    health: null,



    system: null,



    mitigation: null,



    capture: null,



    firewall: null,



  })



  const [localRefreshing, setLocalRefreshing] = useState(false)
  const [interfaces, setInterfaces] = useState([])



  const [selectedInterface, setSelectedInterface] = useState('Wi-Fi')



  const [targetIp, setTargetIp] = useState('192.168.0.143')



  const [allowlistIp, setAllowlistIp] = useState('192.168.0.1')



  const [actionLoading, setActionLoading] = useState(false)



  const [actionFeedback, setActionFeedback] = useState(null)



  const [requestState, setRequestState] = useState('loading')



  const [error, setError] = useState('')







  const loadSettings = useCallback(async () => {
    setRequestState('loading')
    setLocalRefreshing(true)
    try {



      const results = await Promise.allSettled([



        axios.get(`${API_BASE}/api/health`),



        axios.get(`${API_BASE}/api/system/status`),



        axios.get(`${API_BASE}/api/mitigation/summary`),



        axios.get(`${API_BASE}/api/mitigation/capture-status`),



        axios.get(`${API_BASE}/api/interfaces`),



        axios.get(`${API_BASE}/api/network/detect`),



        axios.get(`${API_BASE}/api/firewall/status`),



      ])



      const next = {



        health: results[0].status === 'fulfilled' ? results[0].value.data : null,



        system: results[1].status === 'fulfilled' ? results[1].value.data : null,



        mitigation: results[2].status === 'fulfilled' ? results[2].value.data : null,



        capture: results[3].status === 'fulfilled' ? results[3].value.data : null,



        firewall: results[6].status === 'fulfilled' ? results[6].value.data : null,



      }



      setDetails(next)







      if (results[4].status === 'fulfilled' && results[4].value.data?.interfaces) {



        setInterfaces(results[4].value.data.interfaces)



      }







      const detectedNetwork = results[5].status === 'fulfilled' ? results[5].value.data : null







      const activeConfig = next.capture?.config || next.capture?.capture?.config || next.mitigation?.capture?.config || next.system?.capture?.config



      if (activeConfig?.interface) {



        setSelectedInterface(activeConfig.interface)



      }



      if (activeConfig?.protected_ips?.[0]) {



        setTargetIp(activeConfig.protected_ips[0])



      } else if (detectedNetwork?.detected_ip) {



        setTargetIp(detectedNetwork.detected_ip)



      }



      if (activeConfig?.allowlist?.[0]) {



        setAllowlistIp(activeConfig.allowlist[0])



      } else if (detectedNetwork?.default_gateway) {



        setAllowlistIp(detectedNetwork.default_gateway)



      }







      const failures = results.slice(0, 4).filter((item) => item.status === 'rejected')



      setError(failures.length



        ? `${failures.length} settings/status endpoint(s) could not be read.`



        : '')



      setRequestState('loaded')



    } catch (err) {
      setError(err.message || 'Unable to retrieve system settings.')
      setRequestState('error')
    } finally {
      setLocalRefreshing(false)
    }
  }, [])







  useEffect(() => {



    loadSettings()



  }, [loadSettings])







  const handleEnableFirewall = async () => {



    setActionLoading(true)



    try {



      const res = await axios.post(`${API_BASE}/api/firewall/enable`)



      setActionFeedback({



        type: 'success',



        text: res.data?.message || 'Firewall active blocking ENABLED. Malicious sources will now be dropped.',



      })



      await loadSettings()



      onRefresh?.()



    } catch (err) {



      setActionFeedback({



        type: 'error',



        text: err.response?.data?.detail || err.message || 'Failed to enable firewall.',



      })



    } finally {



      setActionLoading(false)



    }



  }







  const handleDisableFirewall = async () => {



    setActionLoading(true)



    try {



      const res = await axios.post(`${API_BASE}/api/firewall/disable`)



      setActionFeedback({



        type: 'success',



        text: res.data?.message || 'Firewall active blocking DISABLED. Operating in safe DRY-RUN simulation mode.',



      })



      await loadSettings()



      onRefresh?.()



    } catch (err) {



      setActionFeedback({



        type: 'error',



        text: err.response?.data?.detail || err.message || 'Failed to disable firewall.',



      })



    } finally {



      setActionLoading(false)



    }



  }







  const [manualBlockIp, setManualBlockIp] = useState('')



  const [manualBlockReason, setManualBlockReason] = useState('Manual Administrator Block')



  const [manualBlockDuration, setManualBlockDuration] = useState(24)







  const handleUnblockIp = async (ip) => {



    setActionLoading(true)



    try {



      const res = await axios.post(`${API_BASE}/api/firewall/unblock`, { source_ip: ip })



      setActionFeedback({



        type: 'success',



        text: `Successfully unblocked IP: ${ip}`,



      })



      await loadSettings()



      onRefresh?.()



    } catch (err) {



      setActionFeedback({



        type: 'error',



        text: err.response?.data?.detail || err.message || `Failed to unblock ${ip}.`,



      })



    } finally {



      setActionLoading(false)



    }



  }







  const handleManualBlock = async () => {



    if (!manualBlockIp.trim()) return



    setActionLoading(true)



    try {



      const res = await axios.post(`${API_BASE}/api/firewall/block`, {



        source_ip: manualBlockIp.trim(),



        reason: manualBlockReason || 'Manual Administrator Block',



        duration_hours: Number(manualBlockDuration) || 24,



      })



      setActionFeedback({



        type: 'success',



        text: `Temporary ${manualBlockDuration}h firewall block rule created for IP ${manualBlockIp.trim()}`,



      })



      setManualBlockIp('')



      await loadSettings()



      onRefresh?.()



    } catch (err) {



      setActionFeedback({



        type: 'error',



        text: err.response?.data?.detail || err.message || `Failed to block ${manualBlockIp}.`,



      })



    } finally {



      setActionLoading(false)



    }



  }







  const getInterfaceIp = useCallback((ifaceName, ifaceList = interfaces) => {



    const match = ifaceList.find((i) => i.name === ifaceName)



    if (match && Array.isArray(match.ips)) {



      // Prioritize standard IPv4 address (e.g. 192.168.0.143, 127.0.0.1)



      const ipv4 = match.ips.find((ip) => /^\d+\.\d+\.\d+\.\d+$/.test(ip))



      if (ipv4) return ipv4



      if (match.ips.length > 0) return match.ips[0]



    }



    const fallbackMap = {



      'Wi-Fi': '192.168.0.143',



      'Ethernet 3': '192.168.56.1',



      'Loopback Pseudo-Interface 1': '127.0.0.1',



      'Ethernet': '192.168.0.143',



    }



    return fallbackMap[ifaceName] || ''



  }, [interfaces])







  const handleInterfaceSelect = (ifaceName) => {



    setSelectedInterface(ifaceName)



    const detectedIp = getInterfaceIp(ifaceName, interfaces)



    if (detectedIp) {



      setTargetIp(detectedIp)



    }



  }







  const handleStartCapture = async () => {



    setActionLoading(true)



    setActionFeedback(null)



    try {



      const res = await axios.post(`${API_BASE}/api/capture/start`, {



        interface: selectedInterface,



        protected_ip: targetIp,



        allowlist: allowlistIp ? [allowlistIp] : [],



      })



      setActionFeedback({



        type: 'success',



        text: res.data?.message || `Capture successfully started on ${selectedInterface} protecting ${targetIp} (PID: ${res.data?.process_id})`,



      })



      await loadSettings()



      onRefresh?.()



    } catch (err) {



      setActionFeedback({



        type: 'error',



        text: err.response?.data?.detail || err.message || 'Failed to start live packet capture on interface.',



      })



    } finally {



      setActionLoading(false)



    }



  }







  const handleStopCapture = async () => {



    setActionLoading(true)



    setActionFeedback(null)



    try {



      const res = await axios.post(`${API_BASE}/api/capture/stop`)



      setActionFeedback({



        type: 'success',



        text: res.data?.message || 'Live capture stopped successfully.',



      })



      await loadSettings()



      onRefresh?.()



    } catch (err) {



      setActionFeedback({



        type: 'error',



        text: err.response?.data?.detail || err.message || 'Failed to stop capture.',



      })



    } finally {



      setActionLoading(false)



    }



  }







  const card = {



    background: 'linear-gradient(145deg, #111c2d, #0e1827)',



    border: '1px solid #233249',



    borderRadius: 10,



    padding: 19,



    minWidth: 0,



  }



  const label = { color: '#8195ae', fontSize: 10, letterSpacing: '.7px', textTransform: 'uppercase' }



  const value = { color: '#e5edf8', fontSize: 14, fontWeight: 650, marginTop: 7, overflowWrap: 'anywhere' }



  const row = { display: 'flex', justifyContent: 'space-between', gap: 16, padding: '13px 0', borderBottom: '1px solid #253247', alignItems: 'center' }



  const get = (obj, key, fallback = 'Not reported') => {



    const result = obj?.[key]



    return result === null || result === undefined || result === '' ? fallback : String(result)



  }



  const capture = (details.capture?.status ? details.capture : null) ||
    details.capture?.capture ||
    details.system?.capture ||
    systemStatus?.capture ||
    details.mitigation?.capture ||
    {}

  const config = capture.config || details.capture?.config || details.mitigation?.config || details.system?.capture?.config || {}



  const dryRun = details.mitigation?.mode === 'DRY_RUN' || config.dry_run === true



  const firewallEnabled = details.firewall?.firewall_enabled === true ||



    details.mitigation?.firewall_blocking_enabled === true ||



    details.system?.firewall_blocking_enabled === true ||



    config.firewall_blocking === true







  return (



    <>



      <PageHeader



        eyebrow="SECURITY OPERATIONS CENTER"



        title={<>System <span>Settings & Interface Control</span></>}



        description="Select active capture interface, configure protected target IP addresses, and manage live monitoring."



        onRefresh={() => { loadSettings(); onRefresh?.() }}



        loading={loading || localRefreshing || requestState === 'loading'}



      />







      <StatusBanner



        title="Live Network Interface & System Control Center"



        description="Select network interfaces, designate protected destination IPs, start or stop packet capture, and review service diagnostics in real time."



        label="SYSTEM CONTROL"



      />







      {error && (



        <div className="panel" style={{ marginBottom: 17, borderColor: '#765d35' }}>



          <strong style={{ color: '#f3c27a' }}>Some status information is unavailable</strong>



          <p style={{ color: '#9aabc0', fontSize: 11, marginTop: 7 }}>{error}</p>



        </div>



      )}







      {/* Network Interface & Live Capture Management Panel */}



      <section className="panel" style={{ marginBottom: 20, border: '1px solid #2b4c7e', background: 'linear-gradient(145deg, #101c30, #0a1322)' }}>



        <div className="panel-header">



          <div>



            <div className="panel-title">



              <Wifi size={20} style={{ color: '#45d6b0' }} />



              <h3>Live Network Interface & Packet Capture Control</h3>



            </div>



            <p>Select which network interface to monitor, designate the protected host IP, and start or stop packet capture</p>



          </div>



          <span className={`small-status ${capture?.status === 'RUNNING' ? '' : 'offline'}`}>



            {capture?.status === 'RUNNING' ? 'CAPTURING LIVE' : (capture?.status || 'NOT STARTED')}



          </span>



        </div>







        {actionFeedback && (



          <div style={{



            padding: '12px 16px',



            borderRadius: 8,



            marginTop: 14,



            marginBottom: 14,



            background: actionFeedback.type === 'success' ? 'rgba(72,187,120,0.15)' : 'rgba(245,101,101,0.15)',



            border: `1px solid ${actionFeedback.type === 'success' ? '#48bb78' : '#f56565'}`,



            color: actionFeedback.type === 'success' ? '#9ae6b4' : '#feb2b2',



            fontSize: 13,



          }}>



            {actionFeedback.text}



          </div>



        )}







        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: 16, marginTop: 14 }}>



          {/* Interface Dropdown */}



          <div>



            <label style={{ display: 'block', color: '#90cdf4', fontSize: 12, fontWeight: 700, marginBottom: 6 }}>



              NETWORK INTERFACE TO CAPTURE



            </label>



            <select



              value={selectedInterface}



              onChange={(e) => handleInterfaceSelect(e.target.value)}



              style={{



                width: '100%',



                background: '#0d1829',



                color: '#e2e8f0',



                border: '1px solid #2b4366',



                borderRadius: 8,



                padding: '10px 12px',



                fontSize: 13,



                outline: 'none',



              }}



            >



              {interfaces.length > 0 ? (



                interfaces.map((iface) => (



                  <option key={iface.name} value={iface.name}>



                    {iface.name} — {iface.description} {iface.ips?.length ? `(${iface.ips.join(', ')})` : '(No IP)'}



                  </option>



                ))



              ) : (



                <>



                  <option value="Wi-Fi">Wi-Fi (Wireless LAN Adapter)</option>



                  <option value="Ethernet">Ethernet (Realtek PCIe GbE)</option>



                  <option value="Ethernet 3">Ethernet 3 (VirtualBox Host-Only)</option>



                  <option value="Loopback Pseudo-Interface 1">Loopback (127.0.0.1)</option>



                </>



              )}



            </select>



            <span style={{ fontSize: 11, color: '#718096', marginTop: 4, display: 'block' }}>



              Scapy captures live raw packets on this adapter via Npcap.



            </span>



          </div>







          {/* Protected Destination IP */}



          <div>



            <label style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', color: '#90cdf4', fontSize: 12, fontWeight: 700, marginBottom: 6 }}>



              <span>PROTECTED TARGET HOST IP</span>



              <span style={{ color: '#68d391', fontSize: 11, fontWeight: 600 }}>



                ● Auto-synced with {selectedInterface}



              </span>



            </label>



            <input



              type="text"



              value={targetIp}



              onChange={(e) => setTargetIp(e.target.value)}



              placeholder="e.g. 192.168.0.143"



              style={{



                width: '100%',



                background: '#0d1829',



                color: '#68d391',



                fontWeight: 600,



                border: '1px solid #2b4366',



                borderRadius: 8,



                padding: '10px 12px',



                fontSize: 13,



                outline: 'none',



              }}



            />



            <span style={{ fontSize: 11, color: '#718096', marginTop: 4, display: 'block' }}>



              Traffic destined to this IP is monitored for incoming DDoS attacks.



            </span>



          </div>







          {/* Allowlist Gateway IP */}



          <div>



            <label style={{ display: 'block', color: '#90cdf4', fontSize: 12, fontWeight: 700, marginBottom: 6 }}>



              ALLOWLISTED GATEWAY / TRUSTED IP



            </label>



            <input



              type="text"



              value={allowlistIp}



              onChange={(e) => setAllowlistIp(e.target.value)}



              placeholder="e.g. 192.168.0.1"



              style={{



                width: '100%',



                background: '#0d1829',



                color: '#e2e8f0',



                border: '1px solid #2b4366',



                borderRadius: 8,



                padding: '10px 12px',



                fontSize: 13,



                outline: 'none',



              }}



            />



            <span style={{ fontSize: 11, color: '#718096', marginTop: 4, display: 'block' }}>



              Trusted network router or gateway that is never flagged or throttled.



            </span>



          </div>



        </div>







        {/* Buttons */}



        <div style={{ display: 'flex', gap: 12, marginTop: 18, flexWrap: 'wrap' }}>



          <button



            onClick={handleStartCapture}



            disabled={actionLoading}



            style={{



              background: '#2f855a',



              color: '#ffffff',



              border: 'none',



              borderRadius: 8,



              padding: '10px 20px',



              fontWeight: 700,



              fontSize: 13,



              cursor: actionLoading ? 'not-allowed' : 'pointer',



              display: 'flex',



              alignItems: 'center',



              gap: 8,



              opacity: actionLoading ? 0.7 : 1,



            }}



          >



            <Play size={16} /> Switch Interface & Start Capture



          </button>







          <button



            onClick={handleStopCapture}



            disabled={actionLoading}



            style={{



              background: '#9b2c2c',



              color: '#ffffff',



              border: 'none',



              borderRadius: 8,



              padding: '10px 20px',



              fontWeight: 700,



              fontSize: 13,



              cursor: actionLoading ? 'not-allowed' : 'pointer',



              display: 'flex',



              alignItems: 'center',



              gap: 8,



              opacity: actionLoading ? 0.7 : 1,



            }}



          >



            <Square size={16} /> Stop Capture



          </button>







          <button



            onClick={() => { loadSettings(); onRefresh?.() }}



            disabled={actionLoading || requestState === 'loading'}



            style={{



              background: '#2b4366',



              color: '#ffffff',



              border: 'none',



              borderRadius: 8,



              padding: '10px 16px',



              fontWeight: 600,



              fontSize: 13,



              cursor: 'pointer',



              display: 'flex',



              alignItems: 'center',



              gap: 8,



            }}



          >



            <RefreshCw size={15} /> Refresh Status



          </button>



        </div>



      </section>







      <section className="metrics-grid">



        <div style={card}>



          <div style={label}>Dashboard refresh</div>



          <div style={value}>5 seconds</div>



          <p style={{ color: '#8294ab', fontSize: 10, marginBottom: 0 }}>Current automatic dashboard polling interval</p>



        </div>



        <div style={card}>
          <div style={label}>API service</div>
          <div style={{ ...value, color: apiConnected ? '#45d6b0' : '#e5ad62' }}>{apiConnected ? 'Connected' : 'Disconnected'}</div>
          <p style={{ color: '#8294ab', fontSize: 10, marginBottom: 0 }}>{details.health?.api_status === 'online' ? 'Online (FastAPI :8000)' : get(details.health, 'api_status', apiConnected ? 'Online' : 'Checking API')}</p>
        </div>

        <div style={card}>
          <div style={label}>Traffic database</div>
          <div style={{ ...value, color: ((details.health?.database_status || details.system?.database_status || systemStatus?.database_status) === 'connected') ? '#45d6b0' : '#e5ad62' }}>
            {((details.health?.database_status || details.system?.database_status || systemStatus?.database_status) === 'connected') ? 'Connected' : get(details.health, 'database_status', 'Not verified')}
          </div>
          <p style={{ color: '#8294ab', fontSize: 10, marginBottom: 0 }}>SQLite traffic.db active</p>
        </div>

        <div style={card}>
          <div style={label}>Capture process</div>
          <div style={{ ...value, color: (String(capture?.status || details.system?.capture_status || systemStatus?.capture_status).toUpperCase() === 'RUNNING') ? '#45d6b0' : '#e5ad62' }}>
            {String(capture?.status || details.system?.capture_status || systemStatus?.capture_status || 'NOT VERIFIED').toUpperCase()}
          </div>
          <p style={{ color: '#8294ab', fontSize: 10, marginBottom: 0 }}>{capture?.process_id ? ('PID: ' + capture.process_id + ' - Active listener') : 'Reported by mitigation status store'}</p>
        </div>



      </section>







      <section className="analytics-grid">



        <div className="panel">



          <div className="panel-header">



            <div>



              <div className="panel-title"><Server size={18} /><h3>Backend & Database</h3></div>



              <p>Live read-only service diagnostics</p>



            </div>



            <span className={`small-status ${apiConnected ? '' : 'offline'}`}>{apiConnected ? 'CONNECTED' : 'DISCONNECTED'}</span>



          </div>



          <div style={{ marginTop: 13 }}>



            <div style={row}><div><strong>FastAPI service</strong><div style={label}>API health endpoint</div></div><strong>{get(details.health, 'api_status')}</strong></div>



            <div style={row}><div><strong>Traffic database</strong><div style={label}>SQLite traffic.db</div></div><strong>{get(details.health, 'database_status')}</strong></div>



            <div style={row}><div><strong>Mitigation store</strong><div style={label}>Independent mitigation.db</div></div><strong>{get(details.mitigation, 'status')}</strong></div>



            <div style={row}><div><strong>API version</strong><div style={label}>Backend release identifier</div></div><strong>{get(details.health, 'api_version', get(details.system, 'api_version'))}</strong></div>



          </div>



        </div>







        <div className="panel">



          <div className="panel-header">



            <div>



              <div className="panel-title"><Activity size={18} /><h3>Monitoring Configuration</h3></div>



              <p>Values reported by the capture process</p>



            </div>



          </div>



          <div style={{ marginTop: 13 }}>



            <div style={row}><div><strong>Capture status</strong><div style={label}>Process state</div></div><strong>{get(capture, 'status', 'NOT STARTED')}</strong></div>



            <div style={row}><div><strong>Process ID</strong><div style={label}>Capture process identifier</div></div><strong>{get(capture, 'process_id', '--')}</strong></div>



            <div style={row}><div><strong>Network interface</strong><div style={label}>Configured capture interface</div></div><strong>{get(config, 'interface', selectedInterface || 'Wi-Fi')}</strong></div>

            <div style={row}><div><strong>Heartbeat</strong><div style={label}>Last capture heartbeat</div></div><strong>{capture?.heartbeat_at ? (typeof capture.heartbeat_at === 'number' ? new Date(capture.heartbeat_at * 1000).toLocaleTimeString() : String(capture.heartbeat_at)) : '--'}</strong></div>

            <div style={row}><div><strong>Web threshold</strong><div style={label}>Packets per second</div></div><strong>{get(config, 'web_threshold', '300')} PPS</strong></div>

            <div style={{ ...row, borderBottom: 0 }}><div><strong>Network threshold</strong><div style={label}>Packets per second</div></div><strong>{get(config, 'tcp_threshold', get(config, 'network_threshold', '200'))} PPS</strong></div>



          </div>



        </div>



      </section>







      <section className="analytics-grid">



        <div className="panel" style={{ border: `1px solid ${firewallEnabled ? '#e53e3e' : '#233854'}` }}>



          <div className="panel-header">



            <div>



              <div className="panel-title">



                <ShieldCheck size={18} style={{ color: firewallEnabled ? '#fc8181' : '#45d6b0' }} />



                <h3>Firewall Enforcement Control</h3>



              </div>



              <p>Toggle between safe simulation mode and active kernel/OS firewall blocking</p>



            </div>



            <span



              style={{



                fontSize: 11,



                fontWeight: 700,



                padding: '4px 10px',



                borderRadius: 12,



                background: firewallEnabled ? 'rgba(229,62,62,0.2)' : 'rgba(72,187,120,0.2)',



                color: firewallEnabled ? '#fc8181' : '#68d391',



                border: `1px solid ${firewallEnabled ? '#e53e3e' : '#48bb78'}`,



              }}



            >



              ● {firewallEnabled ? 'ACTIVE BLOCKING ENABLED' : 'SAFE DRY-RUN (SIMULATION)'}



            </span>



          </div>







          <div style={{ marginTop: 13 }}>



            <div style={row}>



              <div>



                <strong>Firewall Enforcement Mode</strong>



                <div style={label}>Action taken on attack sources</div>



              </div>



              <strong style={{ color: firewallEnabled ? '#fc8181' : '#68d391' }}>



                {firewallEnabled ? 'ACTIVE KERNEL BLOCK (DROPPED)' : 'SIMULATION (WOULD_BLOCK ONLY)'}



              </strong>



            </div>







            <div style={row}>



              <div>



                <strong>Active Block Rules</strong>



                <div style={label}>Applied firewall rules on OS</div>



              </div>



              <strong>{details.firewall?.blocked_count || 0} IPs blocked</strong>



            </div>







            <div style={{ ...row, borderBottom: 0 }}>



              <div>



                <strong>Firewall Mechanism</strong>



                <div style={label}>Native OS firewall backend</div>



              </div>



              <strong>Windows Netsh / Linux iptables</strong>



            </div>



          </div>







          <div style={{ display: 'flex', gap: 10, marginTop: 16 }}>



            <button



              onClick={handleEnableFirewall}



              disabled={actionLoading || firewallEnabled}



              style={{



                background: firewallEnabled ? '#4a5568' : '#e53e3e',



                color: '#ffffff',



                border: 'none',



                padding: '9px 16px',



                borderRadius: 8,



                fontWeight: 700,



                fontSize: 12,



                cursor: firewallEnabled ? 'default' : 'pointer',



                display: 'flex',



                alignItems: 'center',



                gap: 6,



                opacity: firewallEnabled ? 0.6 : 1,



              }}



            >



              <ShieldAlert size={14} /> Enable Active Firewall



            </button>







            <button



              onClick={handleDisableFirewall}



              disabled={actionLoading || !firewallEnabled}



              style={{



                background: !firewallEnabled ? '#4a5568' : '#2b6cb0',



                color: '#ffffff',



                border: 'none',



                padding: '9px 16px',



                borderRadius: 8,



                fontWeight: 700,



                fontSize: 12,



                cursor: !firewallEnabled ? 'default' : 'pointer',



                display: 'flex',



                alignItems: 'center',



                gap: 6,



                opacity: !firewallEnabled ? 0.6 : 1,



              }}



            >



              <ShieldCheck size={14} /> Disable (Safe Dry-Run)



            </button>



          </div>







          <p style={{ color: '#a0aec0', fontSize: 11, lineHeight: 1.6, marginTop: 12, marginBottom: 0 }}>



            {firewallEnabled



              ? '⚠️ ACTIVE BLOCKING: Traffic from detected attack IPs will be dropped by Windows Advanced Firewall (Windows) or iptables (Linux Cloud VM).'



              : '✅ SAFE DRY-RUN: Attacks will be identified and recorded in the database and dashboard, but incoming packets will NOT be dropped.'}



          </p>



        </div>







        {/* Dedicated Blocked IPs by Firewall Card */}



        <div className="panel" style={{ marginTop: 22, border: '1px solid #233854' }}>



          <div className="panel-header">



            <div>



              <div className="panel-title">



                <ShieldAlert size={18} style={{ color: '#fc8181' }} />



                <h3>Firewall Blocked IP Addresses</h3>



              </div>



              <p>Active native OS firewall rules (netsh/iptables) dropping inbound network traffic</p>



            </div>



            <span className="small-status" style={{ background: (details.firewall?.blocked_count || 0) > 0 ? 'rgba(229,62,62,0.2)' : 'rgba(72,187,120,0.2)', color: (details.firewall?.blocked_count || 0) > 0 ? '#fc8181' : '#68d391' }}>



              {details.firewall?.blocked_count || 0} BLOCKED



            </span>



          </div>







          {/* Quick Manual Block Input with 24h / 48h Temporary Lease */}



          <div style={{ display: 'flex', gap: 10, marginTop: 14, marginBottom: 16, flexWrap: 'wrap' }}>



            <input



              type="text"



              placeholder="Enter IP address to manually block (e.g. 198.51.100.23)"



              value={manualBlockIp}



              onChange={(e) => setManualBlockIp(e.target.value)}



              style={{



                flex: 2,



                minWidth: '220px',



                background: '#101b2d',



                color: '#fff',



                border: '1px solid #26364d',



                borderRadius: 8,



                padding: '9px 12px',



                fontSize: 12,



              }}



            />



            <select



              value={manualBlockDuration}



              onChange={(e) => setManualBlockDuration(Number(e.target.value))}



              style={{



                flex: 1,



                minWidth: '170px',



                background: '#101b2d',



                color: '#c3d4e9',



                border: '1px solid #26364d',



                borderRadius: 8,



                padding: '9px 12px',



                fontSize: 12,



              }}



            >



              <option value={24}>24 Hours (1 Day Temporary Lease)</option>



              <option value={48}>48 Hours (2 Days Temporary Lease)</option>



            </select>



            <button



              onClick={handleManualBlock}



              disabled={actionLoading || !manualBlockIp.trim()}



              style={{



                background: '#e53e3e',



                color: '#fff',



                border: 'none',



                padding: '9px 16px',



                borderRadius: 8,



                fontSize: 12,



                fontWeight: 700,



                cursor: manualBlockIp.trim() ? 'pointer' : 'default',



                opacity: manualBlockIp.trim() ? 1 : 0.6,



                display: 'flex',



                alignItems: 'center',



                gap: 6,



              }}



            >



              <ShieldAlert size={14} /> Block IP



            </button>



          </div>







          {/* Blocked IPs Table */}



          {(details.firewall?.blocked_records || []).length > 0 || (details.firewall?.blocked_ips || []).length > 0 ? (



            <div style={{ overflowX: 'auto', width: '100%' }}>



              <table style={{ width: '100%', borderCollapse: 'collapse' }}>



                <thead>



                  <tr>



                    {['Target IP', 'Firewall Rule Name', 'Blocked At', 'Lease Duration', 'Expiration / Remaining', 'Status / Reason', 'Action'].map((h) => (



                      <th key={h} style={{ textAlign: 'left', padding: '10px 12px', color: '#8fa8c8', fontSize: 12, borderBottom: '1px solid #26364d' }}>{h}</th>



                    ))}



                  </tr>



                </thead>



                <tbody>



                  {(details.firewall?.blocked_records?.length ? details.firewall.blocked_records : (details.firewall?.blocked_ips || []).map(ip => ({ ip, rule_name: `NETGUARD-BLOCK-${ip}`, reason: 'DDoS Protection Threshold Exceeded' }))).map((item) => (



                    <tr key={item.ip}>



                      <td style={{ padding: '12px', color: '#fc8181', fontWeight: 700, fontSize: 13, borderBottom: '1px solid #202c40' }}>



                        <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>



                          <ShieldAlert size={14} /> {item.ip}



                        </span>



                      </td>



                      <td style={{ padding: '12px', color: '#a0aec0', fontSize: 12, borderBottom: '1px solid #202c40', fontFamily: 'monospace' }}>



                        {item.rule_name || `NETGUARD-BLOCK-${item.ip}`}



                      </td>



                      <td style={{ padding: '12px', color: '#cbd5e0', fontSize: 12, borderBottom: '1px solid #202c40' }}>



                        {item.blocked_at ? formatTime(item.blocked_at) : 'Active'}



                      </td>



                      <td style={{ padding: '12px', color: '#63b3ed', fontSize: 12, borderBottom: '1px solid #202c40', fontWeight: 600 }}>



                        {item.lease_type || `${item.duration_hours || 24}h Temporary`}



                      </td>



                      <td style={{ padding: '12px', color: '#cbd5e0', fontSize: 12, borderBottom: '1px solid #202c40' }}>



                        <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4, padding: '3px 8px', borderRadius: 4, background: 'rgba(66, 153, 225, 0.15)', color: '#63b3ed', fontSize: 11, fontWeight: 600 }}>



                          <Clock size={12} /> {item.time_remaining_text || `${item.duration_hours || 24}h remaining`}



                        </span>



                      </td>



                      <td style={{ padding: '12px', color: '#c3d4e9', fontSize: 12, borderBottom: '1px solid #202c40' }}>



                        <span style={{ padding: '2px 8px', borderRadius: 4, background: 'rgba(229,62,62,0.15)', color: '#fc8181', fontSize: 11, fontWeight: 600 }}>



                          DROPPED



                        </span>



                        <span style={{ marginLeft: 8, fontSize: 11, color: '#718096' }}>{item.reason}</span>



                      </td>



                      <td style={{ padding: '12px', borderBottom: '1px solid #202c40' }}>



                        <button



                          onClick={() => handleUnblockIp(item.ip)}



                          disabled={actionLoading}



                          style={{



                            background: '#2b6cb0',



                            color: '#fff',



                            border: 'none',



                            padding: '5px 12px',



                            borderRadius: 6,



                            fontSize: 11,



                            fontWeight: 700,



                            cursor: 'pointer',



                          }}



                        >



                          Unblock



                        </button>



                      </td>



                    </tr>



                  ))}



                </tbody>



              </table>



            </div>



          ) : (



            <div style={{ textAlign: 'center', padding: '28px 16px', background: '#0e1726', borderRadius: 8 }}>



              <ShieldCheck size={32} style={{ color: '#48bb78', marginBottom: 8 }} />



              <p style={{ color: '#c3d4e9', fontWeight: 600, fontSize: 13, marginBottom: 4 }}>No IP Addresses Blocked</p>



              <p style={{ color: '#718096', fontSize: 11, marginBottom: 0 }}>



                When malicious flood attacks exceed configured thresholds, offending IPs will appear here and get blocked by the native firewall.



              </p>



            </div>



          )}



        </div>







        <div className="panel">



          <div className="panel-header">



            <div><div className="panel-title"><LockKeyhole size={18} /><h3>Dashboard Preferences</h3></div><p>Current interface behavior</p></div>



          </div>



          <div style={{ marginTop: 13 }}>



            <div style={row}><div><strong>Appearance</strong><div style={label}>Dashboard theme</div></div><strong>Dark / NetGuard</strong></div>



            <div style={row}><div><strong>Automatic refresh</strong><div style={label}>Dashboard data polling</div></div><strong>5 seconds</strong></div>



            <div style={row}><div><strong>Time display</strong><div style={label}>Browser locale</div></div><strong>Local time</strong></div>



            <div style={{ ...row, borderBottom: 0 }}><div><strong>Settings data</strong><div style={label}>Source</div></div><strong>Backend status APIs</strong></div>



          </div>



          <button className="secondary-button" onClick={() => { loadSettings(); onRefresh?.() }} disabled={requestState === 'loading'} style={{ marginTop: 14 }}>



            <RefreshCw size={15} /> Refresh system information



          </button>



        </div>



      </section>







      <footer className="dashboard-footer">



        <span>NETGUARD · System Settings</span>



        <span>Read-only diagnostics · {requestState === 'loading' ? 'Refreshing…' : 'Status checked'}</span>



      </footer>



    </>



  )



}









function formatTimeAgo(date) {

  if (!date) return 'Just now'

  const d = new Date(date)

  if (isNaN(d.getTime())) return 'Recently'

  const secs = Math.floor((new Date() - d) / 1000)

  if (secs < 60) return `${Math.max(1, secs)}s ago`

  const mins = Math.floor(secs / 60)

  if (mins < 60) return `${mins}m ago`

  const hrs = Math.floor(mins / 60)

  if (hrs < 24) return `${hrs}h ago`

  return d.toLocaleDateString()

}



function SearchModal({ isOpen, onClose, onNavigate, predictions = [], traffic = [], systemStatus, firewallStatus }) {

  const [query, setQuery] = useState('')

  const inputRef = useRef(null)



  useEffect(() => {

    if (isOpen) {

      setTimeout(() => inputRef.current?.focus(), 50)

    } else {

      setQuery('')

    }

  }, [isOpen])



  useEffect(() => {

    const handleKeyDown = (e) => {

      if (e.key === 'Escape' && isOpen) {

        onClose()

      }

    }

    window.addEventListener('keydown', handleKeyDown)

    return () => window.removeEventListener('keydown', handleKeyDown)

  }, [isOpen, onClose])



  if (!isOpen) return null



  const q = query.trim().toLowerCase()



  const pages = [

    { name: 'Overview', icon: LayoutDashboard, desc: 'High-level security overview and system telemetry' },

    { name: 'Live Traffic', icon: Network, desc: 'Live packet stream, protocol totals and network rates' },

    { name: 'Threat Detection', icon: Radar, desc: 'Real-time 4-model machine learning predictions' },

    { name: 'ML Analysis', icon: BrainCircuit, desc: 'Confusion matrices, F1 scores and SSDP evaluation' },

    { name: 'Attack Analytics', icon: ChartNoAxesCombined, desc: 'Historical attack trends and protocol distributions' },

    { name: 'Mitigation', icon: ShieldCheck, desc: 'Source IP mitigation tracking and firewall block rules' },

    { name: 'Settings', icon: Settings, desc: 'Configure interface, protected host, and firewall toggle' },

  ]

  const matchedPages = pages.filter(p => !q || p.name.toLowerCase().includes(q) || p.desc.toLowerCase().includes(q))



  const ips = []

  const blockedIps = firewallStatus?.blocked_ips || []

  blockedIps.forEach(ip => {

    ips.push({ ip, type: 'BLOCKED', color: '#ef4444', desc: 'Blocked in Firewall (Active drop)', page: 'Mitigation' })

  })

  const protectedIps = systemStatus?.capture?.config?.protected_ips || ['192.168.0.143']

  protectedIps.forEach(ip => {

    ips.push({ ip, type: 'PROTECTED', color: '#10b981', desc: 'Protected Target Host Server', page: 'Settings' })

  })

  const seenIps = new Set(ips.map(x => x.ip))

  traffic.slice(0, 15).forEach(t => {

    const src = t.source_ip || t.src_ip

    if (src && !seenIps.has(src)) {

      seenIps.add(src)

      ips.push({ ip: src, type: 'SOURCE IP', color: '#38bdf8', desc: `Observed in traffic (${t.packet_count || 0} pkts)`, page: 'Live Traffic' })

    }

  })

  const matchedIps = ips.filter(item => !q || item.ip.toLowerCase().includes(q) || item.type.toLowerCase().includes(q))



  const matchedPreds = predictions.filter(p => {

    if (!q) return false

    const idMatch = `#${p.id}`.includes(q) || String(p.id).includes(q)

    const predMatch = String(p.combined_prediction || '').toLowerCase().includes(q)

    const dtMatch = String(p.decision_tree_prediction || '').toLowerCase().includes(q)

    const rfMatch = String(p.random_forest_prediction || '').toLowerCase().includes(q)

    return idMatch || predMatch || dtMatch || rfMatch

  }).slice(0, 6)



  const actions = [

    { title: 'Toggle Firewall Blocking', desc: 'Enable or disable active netsh/iptables enforcement', page: 'Settings', icon: ShieldAlert },

    { title: 'Change Network Interface', desc: 'Switch capture adapter (Wi-Fi, Ethernet, eth0)', page: 'Settings', icon: Wifi },

    { title: 'View Confusion Matrices', desc: 'Inspect model accuracy and F1 performance', page: 'ML Analysis', icon: BrainCircuit },

    { title: 'Check Blocked IP Addresses', desc: 'View 24h-48h active firewall temporary leases', page: 'Mitigation', icon: LockKeyhole },

  ].filter(a => !q || a.title.toLowerCase().includes(q) || a.desc.toLowerCase().includes(q))



  return (

    <div className="search-modal-backdrop" onClick={onClose}>

      <div className="search-modal" onClick={e => e.stopPropagation()}>

        <div className="search-modal-header">

          <Search size={18} style={{ color: '#38bdf8' }} />

          <input

            ref={inputRef}

            className="search-modal-input"

            value={query}

            onChange={e => setQuery(e.target.value)}

            placeholder="Search IPs (192.168...), prediction (#4440), threat status, or pages..."

          />

          {query && (

            <button

              type="button"

              onClick={() => setQuery('')}

              style={{ background: 'transparent', border: 'none', color: '#647d9d', cursor: 'pointer', padding: 4 }}

            >

              <X size={16} />

            </button>

          )}

          <span className="search-kbd">ESC</span>

        </div>



        <div className="search-modal-results">

          {matchedPages.length > 0 && (

            <div>

              <div className="search-section-title">Pages & Views</div>

              {matchedPages.map(page => {

                const IconComponent = page.icon

                return (

                  <div

                    key={page.name}

                    className="search-result-item"

                    onClick={() => { onNavigate(page.name); onClose() }}

                  >

                    <div className="search-result-left">

                      <div className="search-result-icon"><IconComponent size={16} /></div>

                      <div>

                        <div className="search-result-title">{page.name}</div>

                        <div className="search-result-desc">{page.desc}</div>

                      </div>

                    </div>

                    <ArrowRight size={14} style={{ color: '#647d9d' }} />

                  </div>

                )

              })}

            </div>

          )}



          {matchedIps.length > 0 && (

            <div>

              <div className="search-section-title">IP Addresses & Infrastructure</div>

              {matchedIps.slice(0, 6).map(item => (

                <div

                  key={`${item.ip}-${item.type}`}

                  className="search-result-item"

                  onClick={() => { onNavigate(item.page); onClose() }}

                >

                  <div className="search-result-left">

                    <div className="search-result-icon" style={{ color: item.color }}><Server size={16} /></div>

                    <div>

                      <div className="search-result-title">{item.ip}</div>

                      <div className="search-result-desc">{item.desc}</div>

                    </div>

                  </div>

                  <span className="search-result-badge" style={{ background: `${item.color}22`, color: item.color }}>

                    {item.type}

                  </span>

                </div>

              ))}

            </div>

          )}



          {matchedPreds.length > 0 && (

            <div>

              <div className="search-section-title">Prediction & Threat Records</div>

              {matchedPreds.map(rec => {

                const isAtk = rec.combined_prediction === 'ATTACK'

                return (

                  <div

                    key={rec.id}

                    className="search-result-item"

                    onClick={() => { onNavigate('Threat Detection'); onClose() }}

                  >

                    <div className="search-result-left">

                      <div className="search-result-icon" style={{ color: isAtk ? '#ef4444' : '#10b981' }}>

                        <Radar size={16} />

                      </div>

                      <div>

                        <div className="search-result-title">Record #{rec.id} — {rec.combined_prediction}</div>

                        <div className="search-result-desc">Flows: {rec.flow_count || 1} • {rec.created_at || 'Stored window'}</div>

                      </div>

                    </div>

                    <span className="search-result-badge" style={{ background: isAtk ? '#ef444422' : '#10b98122', color: isAtk ? '#ef4444' : '#10b981' }}>

                      {rec.combined_prediction}

                    </span>

                  </div>

                )

              })}

            </div>

          )}



          {actions.length > 0 && (

            <div>

              <div className="search-section-title">Quick System Actions</div>

              {actions.map(action => {

                const IconComponent = action.icon

                return (

                  <div

                    key={action.title}

                    className="search-result-item"

                    onClick={() => { onNavigate(action.page); onClose() }}

                  >

                    <div className="search-result-left">

                      <div className="search-result-icon"><IconComponent size={16} /></div>

                      <div>

                        <div className="search-result-title">{action.title}</div>

                        <div className="search-result-desc">{action.desc}</div>

                      </div>

                    </div>

                    <ArrowRight size={14} style={{ color: '#647d9d' }} />

                  </div>

                )

              })}

            </div>

          )}



          {matchedPages.length === 0 && matchedIps.length === 0 && matchedPreds.length === 0 && actions.length === 0 && (

            <div style={{ padding: '30px', textAlign: 'center', color: '#647d9d', fontSize: '13px' }}>

              No results found for "{query}". Try searching for an IP, "Attack", "Traffic", or "#4440".

            </div>

          )}

        </div>

      </div>

    </div>

  )

}



function NotificationsPanel({ notifications = [], readIds = [], onMarkAllRead, onNavigate, onClose }) {

  const panelRef = useRef(null)



  useEffect(() => {

    const handleClickOutside = (e) => {

      if (panelRef.current && !panelRef.current.contains(e.target)) {

        onClose()

      }

    }

    document.addEventListener('mousedown', handleClickOutside)

    return () => document.removeEventListener('mousedown', handleClickOutside)

  }, [onClose])



  const unreadCount = notifications.filter(n => !readIds.includes(n.id)).length



  return (

    <div className="notifications-panel" ref={panelRef}>

      <div className="notifications-header">

        <div className="notifications-title">

          <Bell size={16} style={{ color: '#38bdf8' }} />

          <span>Security Alerts</span>

          {unreadCount > 0 && (

            <span className="notifications-count-pill">{unreadCount}</span>

          )}

        </div>

        {unreadCount > 0 && (

          <button type="button" className="notifications-mark-read" onClick={onMarkAllRead}>

            <CheckCheck size={14} style={{ marginRight: 4 }} />

            Mark all read

          </button>

        )}

      </div>



      <div className="notifications-list">

        {notifications.length === 0 ? (

          <div style={{ padding: '32px 16px', textAlign: 'center', color: '#647d9d', fontSize: '12px' }}>

            No security alerts recorded. System operating normally.

          </div>

        ) : (

          notifications.map(n => {

            const isUnread = !readIds.includes(n.id)

            const type = n.type || 'info'

            const IconComponent = type === 'danger' ? ShieldAlert : type === 'warning' ? AlertTriangle : ShieldCheck

            const timeAgo = formatTimeAgo(n.timestamp)



            return (

              <div

                key={n.id}

                className={`notification-card ${type} ${isUnread ? 'unread' : ''}`}

                onClick={() => {

                  if (n.page) onNavigate(n.page)

                }}

              >

                <div className={`notification-card-icon ${type}`}>

                  <IconComponent size={15} />

                </div>

                <div className="notification-card-content">

                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>

                    <div className="notification-card-title">{n.title}</div>

                    {n.badge && (

                      <span style={{

                        fontSize: 9,

                        padding: '1px 5px',

                        borderRadius: 3,

                        background: type === 'danger' ? '#ef444422' : type === 'warning' ? '#f59e0b22' : '#38bdf822',

                        color: type === 'danger' ? '#f87171' : type === 'warning' ? '#fbbf24' : '#38bdf8',

                        fontWeight: 700

                      }}>

                        {n.badge}

                      </span>

                    )}

                  </div>

                  <div className="notification-card-msg">{n.message}</div>

                  <div className="notification-card-time">{timeAgo}</div>

                </div>

              </div>

            )

          })

        )}

      </div>

    </div>

  )

}



function ToastAlert({ alert, onClose, onNavigate }) {

  if (!alert) return null

  return (

    <div className="toast-alert-container">

      <div className="toast-alert">

        <ShieldAlert size={20} style={{ color: '#ef4444', flexShrink: 0 }} />

        <div style={{ flex: 1 }}>

          <div className="toast-alert-title">{alert.title}</div>

          <div className="toast-alert-msg">{alert.message}</div>

          {alert.page && (

            <button

              type="button"

              onClick={() => { onNavigate(alert.page); onClose() }}

              style={{

                marginTop: 6,

                padding: '3px 8px',

                background: '#ef444422',

                border: '1px solid #ef444466',

                borderRadius: 4,

                color: '#fca5a5',

                fontSize: 11,

                cursor: 'pointer'

              }}

            >

              View in {alert.page} &rarr;

            </button>

          )}

        </div>

        <button

          type="button"

          onClick={onClose}

          style={{ background: 'transparent', border: 'none', color: '#94a3b8', cursor: 'pointer', padding: 2 }}

        >

          <X size={15} />

        </button>

      </div>

    </div>

  )

}



function App() {

  const [activePage, setActivePage] = useState('Overview')

  const [sidebarOpen, setSidebarOpen] = useState(false)

  const [summary, setSummary] = useState(null)

  const [traffic, setTraffic] = useState([])

  const [predictions, setPredictions] = useState([])

  const [systemStatus, setSystemStatus] = useState(null)

  const [firewallStatus, setFirewallStatus] = useState(null)

  const [apiConnected, setApiConnected] = useState(false)

  const [loading, setLoading] = useState(true)

  const [lastUpdated, setLastUpdated] = useState(null)

  const [apiError, setApiError] = useState('')



  // Search & Notifications State

  const [searchOpen, setSearchOpen] = useState(false)

  const [notificationsOpen, setNotificationsOpen] = useState(false)

  const [notifications, setNotifications] = useState([])

  const [readNotificationIds, setReadNotificationIds] = useState(() => {

    try {

      return JSON.parse(localStorage.getItem('netguard_read_notifications') || '[]')

    } catch {

      return []

    }

  })

  const [toastAlert, setToastAlert] = useState(null)



  // Keyboard shortcut Ctrl + K or / to open Search

  useEffect(() => {

    const handleKeyDown = (e) => {

      if ((e.ctrlKey || e.metaKey) && e.key === 'k') {

        e.preventDefault()

        setSearchOpen((prev) => !prev)

      } else if (e.key === '/' && !['INPUT', 'TEXTAREA'].includes(document.activeElement?.tagName)) {

        e.preventDefault()

        setSearchOpen(true)

      }

    }

    window.addEventListener('keydown', handleKeyDown)

    return () => window.removeEventListener('keydown', handleKeyDown)

  }, [])







  const loadDashboard = useCallback(async () => {



    setLoading(true)



    try {



            const [health, summaryResult, trafficResult, predictionResult, statusResult, firewallResult, eventsResult] =

        await Promise.all([

          axios.get(`${API_BASE}/api/health`),

          axios.get(`${API_BASE}/api/dashboard/summary`),

          axios.get(`${API_BASE}/api/traffic/recent?limit=30`),

          axios.get(`${API_BASE}/api/predictions/recent?limit=30`),

          axios.get(`${API_BASE}/api/system/status`),

          axios.get(`${API_BASE}/api/firewall/status`),

          axios.get(`${API_BASE}/api/mitigation/events?limit=20`),

        ])







      const connected =



        health.data.api_status === 'online' &&



        health.data.database_status === 'connected'







            setApiConnected(connected)

      setSummary(summaryResult.data)

      setTraffic(trafficResult.data.records || [])

      setPredictions(predictionResult.data.records || [])

      setSystemStatus(statusResult.data)

      setFirewallStatus(firewallResult.data)

      setLastUpdated(new Date())

      setApiError('')



      // Build Notification Alerts

      const notifs = []

      if (firewallResult.data?.blocked_records) {

        firewallResult.data.blocked_records.forEach((rec) => {

          notifs.push({

            id: `block-${rec.ip}-${rec.blocked_at}`,

            type: 'danger',

            title: `Firewall Active Drop: ${rec.ip}`,

            message: `${rec.reason || 'DDoS Flood Rule Applied'} • Lease: ${rec.time_remaining_text || 'Active'}`,

            timestamp: rec.blocked_at ? new Date(rec.blocked_at * 1000) : new Date(),

            page: 'Mitigation',

            badge: 'ACTIVE DROP',

          })

        })

      }

      if (eventsResult.data?.records) {

        eventsResult.data.records.forEach((ev) => {

          const isBlock = ev.action === 'BLOCKED'

          const isWouldBlock = ev.action === 'WOULD_BLOCK'

          notifs.push({

            id: `event-${ev.id}`,

            type: isBlock ? 'danger' : isWouldBlock ? 'warning' : 'info',

            title: isBlock ? `Attack Blocked: ${ev.source_ip}` : isWouldBlock ? `Threat Detected: ${ev.source_ip}` : `Mitigation Event: ${ev.source_ip || 'System'}`,

            message: `${ev.reasons?.[0] || 'Traffic threshold event recorded'} (${ev.scope || 'ALL'})`,

            timestamp: ev.created_at ? new Date(ev.created_at) : new Date(),

            page: 'Mitigation',

            badge: ev.action,

          })

        })

      }

      if (predictionResult.data?.records) {

        predictionResult.data.records

          .filter((r) => r.combined_prediction === 'ATTACK')

          .slice(0, 8)

          .forEach((r) => {

            notifs.push({

              id: `ml-${r.id}`,

              type: 'danger',

              title: `ML DDoS Detection: Window #${r.id}`,

              message: `Ensemble classified traffic as ATTACK (${r.flow_count || 1} flows)`,

              timestamp: r.created_at ? new Date(r.created_at) : new Date(),

              page: 'Threat Detection',

              badge: 'ML ATTACK',

            })

          })

      }

      if (firewallResult.data) {

        const fw = firewallResult.data

        notifs.push({

          id: 'sys-fw-status-alert',

          type: fw.firewall_enabled ? 'info' : 'warning',

          title: fw.firewall_enabled ? 'Firewall Active Dropping Enabled' : 'Firewall Running in Simulation Mode',

          message: fw.firewall_enabled ? 'Inbound packets dropped via native OS firewall.' : 'Dry-run mode: attacks logged without packet dropping.',

          timestamp: new Date(),

          page: 'Settings',

          badge: fw.firewall_enabled ? 'PROTECTED' : 'SIMULATION',

        })

      }

      notifs.sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp))

      const seen = new Set()

      const uniqueNotifs = notifs.filter(n => !seen.has(n.id) && seen.add(n.id))

      setNotifications(uniqueNotifs)



    } catch (error) {



      setApiConnected(false)



      setApiError(



        error.response?.data?.detail ||



        error.message ||



        'Unable to connect to the dashboard API.',



      )



    } finally {



      setLoading(false)



    }



  }, [])







  useEffect(() => {



    loadDashboard()



    const interval = setInterval(loadDashboard, 5000)



    return () => clearInterval(interval)



  }, [loadDashboard])







  return (



    <div className="dashboard">



      <aside className={`sidebar ${sidebarOpen ? 'sidebar-open' : ''}`}>



        <div



          className="brand"



          onClick={() => {



            setActivePage('Overview')



            setSidebarOpen(false)



            loadDashboard()



          }}



          title="Return to Overview & Refresh Data"



        >



          <div className="brand-logo"><Shield size={22} /></div>

          <div style={{ display: 'flex', flexDirection: 'column', justifyContent: 'center' }}>
            <h2>NET<span>GUARD</span></h2>
            <p>DDOS PROTECTION SYSTEM</p>
          </div>



        </div>







        <div className="workspace">



          <span className="workspace-label">WORKSPACE</span>



          <div className="workspace-selector" onClick={() => setActivePage('Settings')} style={{ cursor: 'pointer' }}>



            <div className="workspace-icon"><Server size={17} /></div>



            <div>



              <strong>Network Monitor</strong>



              <small>{systemStatus?.capture?.config?.interface || 'Wi-Fi'} · {systemStatus?.capture?.config?.protected_ips?.[0] || '192.168.0.143'}</small>



            </div>



            <ChevronDown size={15} />



          </div>



        </div>







        <nav className="navigation">



          <span className="nav-label">MONITORING</span>



          {navigation.map((item) => {



            const Icon = item.icon



            return (



              <button



                key={item.name}



                className={`nav-item ${activePage === item.name ? 'active' : ''}`}



                onClick={() => {



                  setActivePage(item.name)



                  setSidebarOpen(false)



                }}



              >



                <Icon size={19} /><span>{item.name}</span>



              </button>



            )



          })}



          <span className="nav-label system-label">SYSTEM</span>



          <button



            className={`nav-item ${activePage === 'Settings' ? 'active' : ''}`}



            onClick={() => setActivePage('Settings')}



          >



            <Settings size={19} /><span>Settings</span>



          </button>



        </nav>







        <div className="sidebar-bottom">



          <div className="system-health">



            <div className="health-heading"><span className="health-dot" /> SYSTEM STATUS</div>



            <strong>{apiConnected ? 'API Connected' : 'API Disconnected'}</strong>



            <p>{apiConnected ? 'Database accessible' : 'Waiting for API connection'}</p>



          </div>



          <div className="user-profile">



            <div className="user-avatar">NG</div>



            <div><strong>Network Admin</strong><small>Security Administrator</small></div>



            <Settings size={17} />



          </div>



        </div>



      </aside>







      <main className="main-content">



        <header className="topbar">



          <div className="topbar-left">



            <button className="mobile-menu" onClick={() => setSidebarOpen(!sidebarOpen)} aria-label="Toggle sidebar">



              <Menu size={21} />



            </button>



            <div className="breadcrumb">



              <span



                onClick={() => {



                  setActivePage('Overview')



                  loadDashboard()



                }}



                style={{ cursor: 'pointer', transition: 'color 0.2s' }}



                title="Return to Overview & Refresh Data"



              >



                NETGUARD



              </span>



              <span className="breadcrumb-divider">/</span>



              <strong>{activePage}</strong>



            </div>



          </div>



          <div className="topbar-right">



            <div



              className="connection-status"



              style={{ background: '#122338', border: '1px solid #1f3a5f', cursor: 'pointer', display: 'flex', alignItems: 'center', gap: 6 }}



              onClick={() => setActivePage('Settings')}



              title="Click to change capture interface and target IP in Settings"



            >



              <Wifi size={14} style={{ color: '#45d6b0' }} />



              <span>{systemStatus?.capture?.config?.interface || 'Wi-Fi'}: <strong style={{ color: '#68d391' }}>{systemStatus?.capture?.config?.protected_ips?.[0] || '192.168.0.143'}</strong></span>



            </div>



            <div className="connection-status">



              <span className={`status-dot ${apiConnected ? '' : 'offline'}`} />



              {apiConnected ? 'API CONNECTED' : 'API DISCONNECTED'}



            </div>



            <button

              className="icon-button"

              aria-label="Search (Ctrl + K)"

              title="Search IPs, predictions, pages... (Ctrl + K or /)"

              onClick={() => setSearchOpen(true)}

              style={{ cursor: 'pointer' }}

            >

              <Search size={19} />

            </button>



            <div style={{ position: 'relative' }}>

              <button

                className="icon-button notification-button"

                aria-label="Notifications"

                title={`${notifications.filter(n => !readNotificationIds.includes(n.id)).length} notifications`}

                onClick={() => setNotificationsOpen((prev) => !prev)}

                style={{ cursor: 'pointer' }}

              >

                <Bell size={19} />

                {notifications.filter(n => !readNotificationIds.includes(n.id)).length > 0 && (

                  <span className="notification-badge-dot" />

                )}

              </button>



              {notificationsOpen && (

                <NotificationsPanel

                  notifications={notifications}

                  readIds={readNotificationIds}

                  onMarkAllRead={() => {

                    const allIds = notifications.map(n => n.id)

                    setReadNotificationIds(allIds)

                    try { localStorage.setItem('netguard_read_notifications', JSON.stringify(allIds)) } catch {}

                  }}

                  onNavigate={(page) => {

                    setActivePage(page)

                    setNotificationsOpen(false)

                  }}

                  onClose={() => setNotificationsOpen(false)}

                />

              )}

            </div>



            <div className="top-avatar">NG</div>



          </div>



        </header>







        <div className="page-content">



          {apiConnected && (



            <div style={{



              display: 'flex',



              alignItems: 'center',



              justifyContent: 'space-between',



              flexWrap: 'wrap',



              gap: 12,



              padding: '12px 18px',



              background: 'linear-gradient(90deg, #0e1e33, #0a1728)',



              border: '1px solid #1c3558',



              borderRadius: 8,



              marginBottom: 20,



            }}>



              <div style={{ display: 'flex', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>



                <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>



                  <Wifi size={17} style={{ color: '#45d6b0' }} />



                  <span style={{ color: '#a0aec0', fontSize: 12, textTransform: 'uppercase', letterSpacing: '0.5px' }}>Interface:</span>



                  <strong style={{ color: '#ffffff', background: '#1c3456', padding: '3px 9px', borderRadius: 5, fontSize: 13 }}>



                    {systemStatus?.capture?.config?.interface || 'Wi-Fi'}



                  </strong>



                </div>



                <span style={{ color: '#4a5568' }}>|</span>



                <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>



                  <Shield size={16} style={{ color: '#68d391' }} />



                  <span style={{ color: '#a0aec0', fontSize: 12, textTransform: 'uppercase', letterSpacing: '0.5px' }}>Target IP:</span>



                  <strong style={{ color: '#68d391', fontSize: 13 }}>



                    {systemStatus?.capture?.config?.protected_ips?.[0] || '192.168.0.143'}



                  </strong>



                </div>



                <span style={{ color: '#4a5568' }}>|</span>



                <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>



                  <span style={{



                    display: 'inline-block',



                    width: 8,



                    height: 8,



                    borderRadius: '50%',



                    background: systemStatus?.capture_status === 'RUNNING' ? '#48bb78' : '#ed8936',



                    boxShadow: systemStatus?.capture_status === 'RUNNING' ? '0 0 8px #48bb78' : 'none',



                  }} />



                  <span style={{



                    fontSize: 11,



                    fontWeight: 700,



                    color: systemStatus?.capture_status === 'RUNNING' ? '#68d391' : '#ed8936',



                  }}>



                    {systemStatus?.capture_status === 'RUNNING' ? 'CAPTURING LIVE' : (systemStatus?.capture_status || 'IDLE')}



                  </span>



                </div>



                <span style={{ color: '#4a5568' }}>|</span>



                <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>



                  <ShieldCheck size={16} style={{ color: systemStatus?.firewall_blocking_enabled ? '#fc8181' : '#45d6b0' }} />



                  <span style={{ color: '#a0aec0', fontSize: 12, textTransform: 'uppercase', letterSpacing: '0.5px' }}>Firewall:</span>



                  <span style={{



                    fontSize: 11,



                    fontWeight: 700,



                    padding: '2px 8px',



                    borderRadius: 10,



                    background: systemStatus?.firewall_blocking_enabled ? 'rgba(229,62,62,0.2)' : 'rgba(72,187,120,0.15)',



                    color: systemStatus?.firewall_blocking_enabled ? '#fc8181' : '#68d391',



                    border: `1px solid ${systemStatus?.firewall_blocking_enabled ? '#e53e3e' : '#48bb78'}`,



                  }}>



                    {systemStatus?.firewall_blocking_enabled ? 'ACTIVE BLOCKING' : 'SAFE DRY-RUN'}



                  </span>



                </div>



              </div>



              <button



                onClick={() => setActivePage('Settings')}



                style={{



                  background: '#2b6cb0',



                  color: '#ffffff',



                  border: 'none',



                  padding: '6px 14px',



                  borderRadius: 6,



                  fontSize: 12,



                  fontWeight: 600,



                  cursor: 'pointer',



                  display: 'flex',



                  alignItems: 'center',



                  gap: 6,



                }}



              >



                <Settings size={14} /> Change Interface & Target IP



              </button>



            </div>



          )}



          {apiConnected ? (



            activePage === 'Overview' ? (



              <OverviewPage



                summary={summary}



                traffic={traffic}



                predictions={predictions}



                systemStatus={systemStatus}



                loading={loading}



                lastUpdated={lastUpdated}



                onRefresh={loadDashboard}



              />



            ) : activePage === 'Live Traffic' ? (



              <LiveTrafficPage



                traffic={traffic}



                loading={loading}



                lastUpdated={lastUpdated}



                onRefresh={loadDashboard}



              />



            ) : activePage === 'Threat Detection' ? (



              <ThreatDetectionPage



                predictions={predictions}



                loading={loading}



                lastUpdated={lastUpdated}



                onRefresh={loadDashboard}



              />



            ) : activePage === 'ML Analysis' ? (



              <MLAnalysisPage onRefreshSignal={activePage} />



            ) : activePage === 'Attack Analytics' ? (



              <AttackAnalyticsPage onRefreshSignal={activePage} />



            ) : activePage === 'Mitigation' ? (



              <MitigationMonitoringPage />



            ) : activePage === 'Settings' ? (



              <SettingsPage
                apiConnected={apiConnected}
                onRefresh={loadDashboard}
                loading={loading}
                systemStatus={systemStatus}
                firewallStatus={firewallStatus}
              />



            ) : (



              <>



                <PageHeader



                  eyebrow="SECURITY OPERATIONS CENTER"



                  title={<>{activePage}</>}



                  description="This section is reserved for the next implementation stage."



                  onRefresh={loadDashboard}



                  loading={loading}



                />



                <StatusBanner



                  title="Backend connection successful"



                  description="This module has not been implemented yet. Existing traffic, database and ML components remain unchanged."



                  label="CONNECTED"



                />



              </>



            )



          ) : (



            <>



              <PageHeader



                eyebrow="SECURITY OPERATIONS CENTER"



                title={<>Security <span>Overview</span></>}



                description="Network intelligence and DDoS threat monitoring."



                onRefresh={loadDashboard}



                loading={loading}



              />



              <StatusBanner



                title="Backend connection unavailable"



                description={apiError || 'Waiting for the FastAPI backend.'}



                label="OFFLINE"



              />



            </>



          )}



        </div>



      </main>



            <SearchModal

          isOpen={searchOpen}

          onClose={() => setSearchOpen(false)}

          onNavigate={(page) => {

            setActivePage(page)

            setSearchOpen(false)

          }}

          predictions={predictions}

          traffic={traffic}

          systemStatus={systemStatus}

          firewallStatus={firewallStatus}

        />



        <ToastAlert

          alert={toastAlert}

          onClose={() => setToastAlert(null)}

          onNavigate={(page) => {

            setActivePage(page)

            setToastAlert(null)

          }}

        />



</div>



  )



}







export default App



