"""Alloy Hearth. Each phrase is written in milliseconds and semitones.
A bank plays the same event grammar through a different set of instruments.
Nothing here references a recording, MIDI file, plugin, or sound font.
"""
banks=[
("Polished Alloy","Modal tines, a spring catch and a warm electric chord.","The bright edge belongs to the chrome trim. A low, rounded chord hangs behind it like light reflected in the shield.","#ff9154"),
("Banked Coals","Felt keys, hollow wood and a faint dry crackle.","A softer voice for a shared room. Each strike fades quickly into a wooden knock with little metallic ring.","#ffba68"),
("Glass Orbit","Glass mallets, detuned dew drops and stereo reflections.","A brighter take on jewel-colored desktop skins. Longer reflections follow the glass, especially on the opening signature.","#92e2df"),
("Boot ROM","Stepped FM keys, clipped harmonics and a digital chirp.","A compact PC sound card voice. The steps are quantized inside the synthesizer, then filtered and exported in the same PCM format.","#bfbdff"),
("Switchgear","Relay contacts, damped steel and a spring return.","Tactile and close. Two contacts open or close around a pitched body. Particularly suited to the installer and file actions.","#f9ce81"),
("First Light","Vowel pad, soft digital piano and a slow bloom.","A more expansive workstation sound. A bank of harmonics forms a wordless choir behind the struck keys. No voices were recorded.","#ffacaa")]
# category | event key | label | poetic title | priority | trigger | gesture | default
events=[
("Protection","activate","Protection activated","Kindle",0,"Background checks have started. Opening the window alone stays silent.","A low strike climbs a fifth and opens into a ninth.","on"),
("Protection","deactivate","Protection deactivated","Bank the fire",0,"The user turned off background checks. Closing the app window alone stays silent.","The activation phrase falls back to its starting note with a soft click.","on"),
("Protection","resumed","Protection restored","Rekindle",0,"Previously unavailable checks have returned and their status is confirmed.","A quick pickup leads to the top of the activation phrase.","on"),
("Protection","first-run","First launch","Hearthmark",0,"Optional first-run signature. Play once on the welcome screen, never on every login.","A five-note theme stretches out for the welcome screen.","optional"),
("System","setup-ready","Setup complete","First spark",0,"Setup finished and the scanner test passed. Skip the welcome sound if setup just played.","Three closely spaced notes settle on a long bell.","on"),
("System","test-failed","Scanner test failed","Misfire",4,"The scanner test failed. Keep the explanation and retry path visible.","Three clipped knocks, then a low unresolved accent.","on"),
("System","offline-ready","Offline recovery ready","Lantern",0,"The proposed read-only recovery interface is ready for target selection. The scan has not started.","A hollow fifth opens slowly, with space between the strikes.","optional"),
("System","disconnected","Update connection lost","Loose contact",0,"An update was interrupted. The desktop can still have usable local definitions.","A small stepped drop ends abruptly.","optional"),
("System","updated","Threat list updated","Fresh wick",0,"The new local threat list is installed. Routine background updates stay quiet by default.","Two light strikes in quick succession.","optional"),
("Scanning","scan-start","Scan started","Sweep",0,"A scan requested by the user has begun. Skip this sound during automatic checks.","A sliding pickup comes to rest on a short key.","optional"),
("Scanning","scan-finished","No new warnings","Clear ember",0,"The selected scan completed without warnings or coverage gaps. This is only about the files checked.","A soft pickup resolves into an open chord.","on"),
("Scanning","scan-stopped","Scan stopped","Brake",0,"The user cancelled a scan. Some files may remain unchecked.","A clipped downward slide and a dry stop.","optional"),
("Scanning","quarantined","File quarantined","Latch",0,"A file was successfully moved into quarantine. The notification identifies the file.","Two dry clicks land on a low note.","on"),
("Scanning","restored-file","File restored","Unlatch",0,"A file was returned from quarantine. This says it moved, without judging its contents.","A mechanical release lifts from the low register.","optional"),
("Scanning","report-saved","Report saved","Emboss",0,"The local report was written successfully. In recovery the destination is separate storage.","A quick stamp with a quiet upper overtone.","optional"),
("Alerts","advisory","New security activity","Tap",1,"An informational activity entry is available. No immediate decision is requested.","One rounded tap in the middle register.","optional"),
("Alerts","review","File needs review","Query",2,"A file was flagged for review. Keep the filename, location and current state in Activity.","Two separated notes rise as a question.","on"),
("Alerts","incomplete","Scan incomplete","Broken line",3,"Some files could not be fully checked. Show the gaps even when there were no matches.","Two short notes, a gap, then a lower answer.","on"),
("Alerts","protection-lost","Protection interrupted","Dropout",4,"A required check or the scanner unexpectedly became unavailable. This is distinct from a manual stop.","Three falling strikes and a low, rough tail.","on"),
("Alerts","match","Possible threat","Striker",4,"A file matched a threat signature. The notice should say whether it was moved or remains in place.","Two quick calls and a wide upward leap.","on"),
("Alerts","intrusion","Major intrusion alert","Watchfire",5,"HearthAV raised a major intrusion alert. Keep the critical message visible and suppress routine sounds.","Three urgent pulses, a pause, then two answering pulses. Play once.","on")]
levels=['Status','Advisory','Review','Warning','High','Critical']
# tuple order: time in ms, pitch above D4, length in ms, velocity, type, bend in semitones
# Types: t tonal strike, b cushioned body, s bright spark, m muted, a alarm, h harmonic bed.
def n(at,p,d,v=1,kind='t',bend=0):return (at,p,d,v,kind,bend)
def chord(at,pitches,d,v):
    return [n(at+5*j,p,d-j*6,v/(1+.12*j),'h') for j,p in enumerate(pitches)]
def write(bank):
    # Hand-voiced variations keep each bank recognizable even in single-channel playback.
    top=[14,16,19,14,12,16][bank]
    a,b,c=0,7,14
    score={
    'activate':[n(0,a,475,.96,'b',-.45),n(130,b,495,.83),n(298,c,735,.78),n(315,2,535,.30,'b'),n(318,19,336,.20,'s')]+chord(212,[-5,0,4,7],785,.23),
    'deactivate':[n(0,14,305,.67),n(138,7,370,.79,'t',.25),n(302,0,500,.94,'b',.35),n(313,-5,418,.48,'m')]+chord(95,[2,7],415,.16),
    'resumed':[n(0,2,195,.55,'m'),n(85,7,334,.79),n(174,14,580,.83),n(181,19,320,.24,'s')]+chord(163,[0,7,11],550,.20),
    'first-run':[n(0,-12,1250,.90,'b',-.5),n(207,0,1030,.8),n(382,7,1020,.80),n(628,14,857,.75,'t',-.32),n(1004,top+5,1510,.65),n(1020,7,1180,.35,'b'),n(1045,0,970,.4,'b')]+chord(51,[-12,-5,0,4],1160,.25)+chord(853,[-12,-5,0,4,11,14],1630,.34),
    'setup-ready':[n(0,0,311,.84),n(101,4,326,.74),n(198,7,397,.70),n(393,12,760,.87),n(405,top,508,.23,'s')]+chord(337,[-5,0,4,7],761,.21),
    'test-failed':[n(0,11,152,.83,'a'),n(170,11,152,.91,'a'),n(340,11,152,.76,'a'),n(602,5,422,1,'a',1),n(617,-7,349,.52,'b')],
    'offline-ready':[n(0,-2,650,.80,'b'),n(330,5,810,.82),n(341,10,588,.28,'s')]+chord(258,[-2,5,10],820,.18),
    'disconnected':[n(0,10,177,.76,'m'),n(119,7,189,.93,'m'),n(234,5,129,.62,'m',.4)],
    'updated':[n(0,7,164,.91,'m'),n(87,11,258,.72,'t')],
    'scan-start':[n(0,0,220,.89,'b',-4.5),n(73,7,236,.74,'m',-2.7)],
    'scan-finished':[n(0,4,313,.75,'b'),n(158,7,506,.75),n(164,12,534,.65),n(178,0,518,.4,'b')]+chord(146,[0,4,9],497,.15),
    'scan-stopped':[n(0,5,193,.81,'m',4),n(115,-3,207,.91,'m',2.4)],
    'quarantined':[n(0,9,128,.76,'m'),n(99,2,213,.85,'m'),n(111,-5,392,.98,'b',1.6),n(117,2,365,.23,'b')],
    'restored-file':[n(0,-5,203,.9,'m'),n(92,2,228,.85,'m'),n(214,9,315,.74,'t',-.6)],
    'report-saved':[n(0,-2,171,.81,'m',.4),n(45,10,227,.43,'s')],
    'advisory':[n(0,6,446,.90,'t',-.26),n(6,-6,308,.38,'b')],
    'review':[n(0,7,189,.78,'t'),n(263,10,450,.94,'t',-.6),n(266,-2,295,.23,'b')],
    'incomplete':[n(0,12,148,.83,'m'),n(165,12,157,.88,'m'),n(521,5,375,1,'a',1.15),n(537,-7,345,.32,'b')],
    'protection-lost':[n(0,14,188,.9,'a'),n(206,10,192,.87,'a'),n(408,5,227,1,'a'),n(685,-1,385,1,'a',2),n(689,-8,365,.3,'b')],
    'match':[n(0,7,159,.97,'a'),n(172,7,157,.92,'a'),n(352,15,369,1,'a',-.68),n(357,3,334,.27,'b')],
    'intrusion':[n(0,15,126,.93,'a'),n(141,9,126,.92,'a'),n(282,15,176,1,'a'),n(609,9,157,.95,'a'),n(778,15,357,1,'a',-.29),n(783,3,291,.32,'b')]
    }
    if bank==1:
        score['activate'] += [n(215,4,281,.32,'b')]
        score['first-run'] += [n(794,11,583,.51,'m')]
    if bank==2:
        score['activate'] += [n(435,21,461,.21,'s')]
        score['first-run'] += [n(1268,14,898,.39,'s'),n(1492,19,762,.24,'s')]
    if bank==3:
        score['first-run'] += [n(703,7,140,.38),n(828,11,128,.45),n(931,14,126,.35)]
        score['activate'] += [n(211,11,166,.4,'m')]
    if bank==4:score['first-run'] +=[n(753,12,178,.34,'m')]
    if bank==5:
        score['first-run'] +=chord(1380,[2,7,11,16],1108,.19)
        score['activate'] +=chord(146,[0,4,7,11],843,.18)
    return score
