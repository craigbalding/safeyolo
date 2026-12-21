SELECT DISTINCT work_id FROM (
SELECT work_id FROM coord_work WHERE room_id=?1 AND work_id=?2
UNION ALL
SELECT work_id FROM coord_work WHERE room_id=?1 AND json_extract(document_json,'$.check.subject.root_work_id')=?2
UNION ALL
SELECT work_id FROM coord_work WHERE room_id=?1 AND json_extract(document_json,'$.challenge.subject.root_work_id')=?2
)
